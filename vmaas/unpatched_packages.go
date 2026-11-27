package vmaas

import (
	"cmp"
	"regexp"
	"slices"
	"time"

	"github.com/pkg/errors"
	"github.com/redhatinsights/vmaas-lib/vmaas/utils"
)

// UnpatchedPackageCPEs maps CPEs to module:stream keys (or "-" for non-modular packages).
type UnpatchedPackageCPEs map[string]map[string][]string

// UnpatchedPackageList maps affected binary package names to their CPEs.
type UnpatchedPackageList map[string]UnpatchedPackageCPEs

type UnpatchedPackages struct {
	Packages   UnpatchedPackageList `json:"unpatched_packages"`
	LastChange time.Time            `json:"last_change" example:"2024-11-20T12:36:49.640592Z"`
	Exported   time.Time            `json:"exported" example:"2024-11-20T12:37:47.605526Z"`
	utils.Pagination
}

type unpatchedPackageKey struct {
	name   string
	cpe    string
	module string
}

type unpatchedCpeMatcher struct {
	cache       *Cache
	matchingIDs map[CpeID]map[CpeID]bool
}

type unpatchedModuleFilter struct {
	name   *regexp.Regexp
	stream *regexp.Regexp
}

type unpatchedFilters struct {
	names                []*regexp.Regexp
	cpes                 []*regexp.Regexp
	modules              []unpatchedModuleFilter
	moduleFilterSupplied bool
}

func compileUnpatchedPatterns(patterns []string, field string) ([]*regexp.Regexp, error) {
	compiled := make([]*regexp.Regexp, 0, len(patterns))
	for _, pattern := range patterns {
		// Validate before wrapping: otherwise a malformed pattern such as "*"
		// could become valid after adding anchors.
		if _, err := regexp.Compile(pattern); err != nil {
			return nil, errors.Wrapf(ErrProcessingInput, "invalid regex in %s: %s", field, err)
		}
		re, err := regexp.Compile(`\A(?:` + pattern + `)\z`)
		if err != nil {
			return nil, errors.Wrapf(ErrProcessingInput, "invalid regex in %s: %s", field, err)
		}
		compiled = append(compiled, re)
	}
	return compiled, nil
}

func matchesUnpatchedPatterns(patterns []*regexp.Regexp, value string) bool {
	for _, pattern := range patterns {
		if pattern.MatchString(value) {
			return true
		}
	}
	return false
}

func compileUnpatchedModules(modules []ModuleStreamPtrs) ([]unpatchedModuleFilter, error) {
	compiled := make([]unpatchedModuleFilter, 0, len(modules))
	for _, module := range modules {
		if module.Module == nil || module.Stream == nil {
			return nil, errors.Wrap(ErrProcessingInput, "module_name and module_stream are required in modules_list")
		}
		names, err := compileUnpatchedPatterns([]string{*module.Module}, "module_name")
		if err != nil {
			return nil, err
		}
		streams, err := compileUnpatchedPatterns([]string{*module.Stream}, "module_stream")
		if err != nil {
			return nil, err
		}
		compiled = append(compiled, unpatchedModuleFilter{names[0], streams[0]})
	}
	return compiled, nil
}

func matchesUnpatchedModule(filters []unpatchedModuleFilter, module ModuleStream) bool {
	if module.Module == "" {
		return false // supplied modules_list selects modular packages only
	}
	for _, filter := range filters {
		if filter.name.MatchString(module.Module) && filter.stream.MatchString(module.Stream) {
			return true
		}
	}
	return false
}

func (req *UnpatchedPackagesRequest) unpatchedFilters() (*unpatchedFilters, error) {
	if req == nil || len(req.PackageNames) == 0 {
		return nil, errors.Wrap(ErrProcessingInput, "'package_name_list' is a required property")
	}
	names, err := compileUnpatchedPatterns(req.PackageNames, "package_name_list")
	if err != nil {
		return nil, err
	}
	filters := &unpatchedFilters{names: names}
	if req.Cpes != nil {
		filters.cpes, err = compileUnpatchedPatterns(req.Cpes, "cpe_list")
		if err != nil {
			return nil, err
		}
	}
	if req.Modules != nil {
		filters.modules, err = compileUnpatchedModules(req.Modules)
		if err != nil {
			return nil, err
		}
		filters.moduleFilterSupplied = true
	}
	return filters, nil
}

func (filters *unpatchedFilters) matchesCPE(cpe string) bool {
	return cpe != "" && (filters.cpes == nil || matchesUnpatchedPatterns(filters.cpes, cpe))
}

func (filters *unpatchedFilters) matchesModule(module ModuleStream) bool {
	return !filters.moduleFilterSupplied || matchesUnpatchedModule(filters.modules, module)
}

func newUnpatchedCpeMatcher(c *Cache) *unpatchedCpeMatcher {
	return &unpatchedCpeMatcher{cache: c, matchingIDs: map[CpeID]map[CpeID]bool{}}
}

func (m *unpatchedCpeMatcher) matches(repositoryCpeID CpeID, csafCpeID CpeID) bool {
	if _, cached := m.matchingIDs[repositoryCpeID]; !cached {
		matching := map[CpeID]bool{repositoryCpeID: true}
		if cpe, found := m.cache.CpeID2Label[repositoryCpeID]; found {
			_, matchingCpeIDs := cpes2variantsCpes(m.cache, []CpeLabel{cpe}, nil)
			for _, cpeID := range matchingCpeIDs {
				matching[cpeID] = true
			}
		}
		m.matchingIDs[repositoryCpeID] = matching
	}
	return m.matchingIDs[repositoryCpeID][csafCpeID]
}

func (c *Cache) unpatchedBinaryNames(nameID NameID, cpeID CpeID, matcher *unpatchedCpeMatcher) []NameID {
	names := map[NameID]bool{}
	for repositoryCpeID, binaryNameIDs := range c.UnpatchedSourceCpe2BinaryNameIDs[nameID] {
		if !matcher.matches(repositoryCpeID, cpeID) {
			continue
		}
		for _, binaryNameID := range binaryNameIDs {
			names[binaryNameID] = true
		}
	}
	if len(names) > 0 {
		binaryNameIDs := make([]NameID, 0, len(names))
		for binaryNameID := range names {
			binaryNameIDs = append(binaryNameIDs, binaryNameID)
		}
		slices.Sort(binaryNameIDs)
		return binaryNameIDs
	}
	if c.UnpatchedBinaryNameIDs[nameID] {
		return []NameID{nameID}
	}
	return nil
}

func (c *Cache) hasNamedCVE(cveIDs []CVEID) bool {
	for _, id := range cveIDs {
		if c.CveNames[int(id)] != "" {
			return true
		}
	}
	return false
}

func unpatchedModuleKey(module ModuleStream) string {
	if module.Module == "" {
		return "-"
	}
	return module.Module + ":" + module.Stream
}

func (c *Cache) forEachUnpatchedProduct(nameID NameID, cpeID CpeID, cpe string, products map[CSAFProductID]CSAFCVEs,
	filters *unpatchedFilters, matcher *unpatchedCpeMatcher, visit func(unpatchedPackageKey, []CVEID),
) {
	for productID, cves := range products {
		product, found := c.CSAFProductID2Product[productID]
		if !found || product.PackageID != 0 || !filters.matchesModule(product.ModuleStream) ||
			len(cves.Unfixed) == 0 || !c.hasNamedCVE(cves.Unfixed) {
			continue
		}
		module := unpatchedModuleKey(product.ModuleStream)
		for _, binaryNameID := range c.unpatchedBinaryNames(nameID, cpeID, matcher) {
			name := c.ID2Packagename[binaryNameID]
			if name != "" && matchesUnpatchedPatterns(filters.names, name) {
				visit(unpatchedPackageKey{name, cpe, module}, cves.Unfixed)
			}
		}
	}
}

// forEachUnpatchedPackage visits each matching binary name / CPE / module
// combination. It does not materialize CVEs for rows outside the requested page.
func (c *Cache) forEachUnpatchedPackage(
	filters *unpatchedFilters, matcher *unpatchedCpeMatcher, visit func(unpatchedPackageKey, []CVEID),
) {
	for cn, products := range c.CSAFCVEs[DefaultVariantSuffix] {
		cpe := string(c.CpeID2Label[cn.CpeID])
		if !filters.matchesCPE(cpe) {
			continue
		}
		c.forEachUnpatchedProduct(cn.NameID, cn.CpeID, cpe, products, filters, matcher, visit)
	}
}

func (c *Cache) unpatchedPackageKeys(filters *unpatchedFilters, matcher *unpatchedCpeMatcher) []unpatchedPackageKey {
	keys := make(map[unpatchedPackageKey]bool)
	c.forEachUnpatchedPackage(filters, matcher, func(key unpatchedPackageKey, _ []CVEID) {
		keys[key] = true
	})
	sortedKeys := make([]unpatchedPackageKey, 0, len(keys))
	for key := range keys {
		sortedKeys = append(sortedKeys, key)
	}
	slices.SortFunc(sortedKeys, func(a, b unpatchedPackageKey) int {
		if n := cmp.Compare(a.name, b.name); n != 0 {
			return n
		}
		if n := cmp.Compare(a.cpe, b.cpe); n != 0 {
			return n
		}
		return cmp.Compare(a.module, b.module)
	})
	return sortedKeys
}

func (c *Cache) unpatchedPackageCVEs(filters *unpatchedFilters, matcher *unpatchedCpeMatcher,
	pageKeys []unpatchedPackageKey,
) map[unpatchedPackageKey]map[string]bool {
	pageCVEs := make(map[unpatchedPackageKey]map[string]bool, len(pageKeys))
	for _, key := range pageKeys {
		pageCVEs[key] = make(map[string]bool)
	}
	c.forEachUnpatchedPackage(filters, matcher, func(key unpatchedPackageKey, cveIDs []CVEID) {
		cveSet, onPage := pageCVEs[key]
		if !onPage {
			return
		}
		for _, id := range cveIDs {
			if cve := c.CveNames[int(id)]; cve != "" {
				cveSet[cve] = true
			}
		}
	})
	return pageCVEs
}

func (c *Cache) unpatchedPackageResponse(pageKeys []unpatchedPackageKey,
	pageCVEs map[unpatchedPackageKey]map[string]bool, pagination utils.Pagination,
) *UnpatchedPackages {
	result := UnpatchedPackages{
		Packages:   make(UnpatchedPackageList),
		LastChange: c.DBChange.LastChange,
		Exported:   c.DBChange.Exported,
		Pagination: pagination,
	}
	for _, key := range pageKeys {
		if result.Packages[key.name] == nil {
			result.Packages[key.name] = make(UnpatchedPackageCPEs)
		}
		if result.Packages[key.name][key.cpe] == nil {
			result.Packages[key.name][key.cpe] = make(map[string][]string)
		}
		cves := make([]string, 0, len(pageCVEs[key]))
		for cve := range pageCVEs[key] {
			cves = append(cves, cve)
		}
		slices.Sort(cves)
		result.Packages[key.name][key.cpe][key.module] = cves
	}
	return &result
}

func (req *UnpatchedPackagesRequest) unpatchedPackages(c *Cache) (*UnpatchedPackages, error) {
	filters, err := req.unpatchedFilters()
	if err != nil {
		return nil, err
	}
	matcher := newUnpatchedCpeMatcher(c)
	pageKeys, pagination := utils.Paginate(c.unpatchedPackageKeys(filters, matcher), req.PaginationRequest)
	pageCVEs := c.unpatchedPackageCVEs(filters, matcher, pageKeys)
	return c.unpatchedPackageResponse(pageKeys, pageCVEs, pagination), nil
}
