package vmaas

import (
	"testing"

	"github.com/redhatinsights/vmaas-lib/vmaas/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUpdateCvesFixedEVRA(t *testing.T) {
	pkg := Package{
		Nevra:  utils.Nevra{Name: "openssl", Epoch: 0, Version: "3.0.7", Release: "1.el9", Arch: "x86_64"},
		String: "openssl-0:3.0.7-1.el9.x86_64",
	}
	cpe := CpeLabel("cpe:/o:redhat:enterprise_linux:9")

	t.Run("repo path records affected with fixed_evra and empty cpe", func(t *testing.T) {
		cves := map[string]VulnerabilityDetail{}
		updateCves(cves, "CVE-2024-0001", pkg, []string{"RHSA-2024:0001"}, "", nil, "0:3.0.7-5.el9.x86_64", false)

		require.Len(t, cves["CVE-2024-0001"].Affected, 1)
		assert.Equal(t, "openssl", cves["CVE-2024-0001"].Affected[0].Name)
		assert.Equal(t, "0:3.0.7-1.el9.x86_64", cves["CVE-2024-0001"].Affected[0].EVRA)
		assert.Equal(t, "0:3.0.7-5.el9.x86_64", cves["CVE-2024-0001"].Affected[0].FixedEVRA)
		assert.Empty(t, cves["CVE-2024-0001"].Affected[0].Cpe)
	})

	t.Run("unpatched cve has no fixed_evra", func(t *testing.T) {
		cves := map[string]VulnerabilityDetail{}
		updateCves(cves, "CVE-2024-0002", pkg, nil, cpe, nil, "", true)

		require.Len(t, cves["CVE-2024-0002"].Affected, 1)
		assert.Empty(t, cves["CVE-2024-0002"].Affected[0].FixedEVRA)
		assert.Equal(t, cpe, cves["CVE-2024-0002"].Affected[0].Cpe)
	})

	t.Run("csaf manual records fixed_evra with cpe", func(t *testing.T) {
		cves := map[string]VulnerabilityDetail{}
		updateCves(cves, "CVE-2024-0003", pkg, []string{"RHSA-1"}, cpe, nil, "0:3.0.7-5.el9.x86_64", false)

		require.Len(t, cves["CVE-2024-0003"].Affected, 1)
		assert.Equal(t, "0:3.0.7-5.el9.x86_64", cves["CVE-2024-0003"].Affected[0].FixedEVRA)
		assert.Equal(t, cpe, cves["CVE-2024-0003"].Affected[0].Cpe)
	})

	t.Run("same package deduplicates keeping first fixed_evra", func(t *testing.T) {
		cves := map[string]VulnerabilityDetail{}
		updateCves(cves, "CVE-2024-0004", pkg, []string{"RHSA-1"}, "", nil, "0:3.0.7-4.el9.x86_64", false)
		updateCves(cves, "CVE-2024-0004", pkg, []string{"RHSA-2"}, "", nil, "0:3.0.7-6.el9.x86_64", false)

		require.Len(t, cves["CVE-2024-0004"].Affected, 1)
		assert.Equal(t, "0:3.0.7-4.el9.x86_64", cves["CVE-2024-0004"].Affected[0].FixedEVRA)
		assert.Len(t, cves["CVE-2024-0004"].Errata, 2)
	})

	t.Run("affected always recorded even without cpe and fixed_evra", func(t *testing.T) {
		cves := map[string]VulnerabilityDetail{}
		updateCves(cves, "CVE-2024-0005", Package{String: "test-pkg"}, []string{"RHSA-1"}, "", nil, "", false)

		require.Len(t, cves["CVE-2024-0005"].Affected, 1)
		assert.Empty(t, cves["CVE-2024-0005"].Affected[0].FixedEVRA)
		assert.Empty(t, cves["CVE-2024-0005"].Affected[0].Cpe)
	})
}

func TestUpdateCvesDeduplication(t *testing.T) {
	t.Run("different packages are not deduplicated", func(t *testing.T) {
		pkg := Package{
			Nevra:  utils.Nevra{Name: "openssl", Epoch: 0, Version: "3.0.7", Release: "1.el9", Arch: "x86_64"},
			String: "openssl-0:3.0.7-1.el9.x86_64",
		}
		pkg2 := Package{
			Nevra:  utils.Nevra{Name: "libssl", Epoch: 0, Version: "3.0.7", Release: "1.el9", Arch: "x86_64"},
			String: "libssl-0:3.0.7-1.el9.x86_64",
		}
		cves := map[string]VulnerabilityDetail{}
		updateCves(cves, "CVE-2024-0006", pkg, []string{"RHSA-1"}, "", nil, "0:3.0.7-5.el9.x86_64", false)
		updateCves(cves, "CVE-2024-0006", pkg2, []string{"RHSA-1"}, "", nil, "0:3.0.7-5.el9.x86_64", false)

		require.Len(t, cves["CVE-2024-0006"].Affected, 2)
	})
}

// TestUpdateCvesPerContextDedup reproduces the vulnerable_package_cve churn: the same package
// name, unpatched under two different module streams, must be recorded as two distinct Affected
// entries so a (name, cpe, module)-keyed consumer stays consistent across systems.
func TestUpdateCvesPerContextDedup(t *testing.T) {
	pkg := Package{
		Nevra:  utils.Nevra{Name: "python3-cryptography", Epoch: 0, Version: "3.2.1", Release: "8.el8_10", Arch: "x86_64"},
		String: "python3-cryptography-0:3.2.1-8.el8_10.x86_64",
	}
	cpe := CpeLabel("cpe:/a:redhat:enterprise_linux:8")
	py38 := ModuleStream{Module: "python38", Stream: "3.8"}
	py39 := ModuleStream{Module: "python39", Stream: "3.9"}

	t.Run("perContext keeps same name under different modules", func(t *testing.T) {
		cves := map[string]VulnerabilityDetail{}
		updateCves(cves, "CVE-2020-36242", pkg, nil, cpe, &py38, "", true)
		updateCves(cves, "CVE-2020-36242", pkg, nil, cpe, &py39, "", true)

		require.Len(t, cves["CVE-2020-36242"].Affected, 2)
		modules := map[string]bool{}
		for _, a := range cves["CVE-2020-36242"].Affected {
			require.NotNil(t, a.Module)
			modules[*a.Module] = true
		}
		assert.True(t, modules["python38"])
		assert.True(t, modules["python39"])
	})

	t.Run("perContext still collapses multilib (same name+cpe+module)", func(t *testing.T) {
		i686 := Package{
			Nevra:  utils.Nevra{Name: "python3-cryptography", Epoch: 0, Version: "3.2.1", Release: "8.el8_10", Arch: "i686"},
			String: "python3-cryptography-0:3.2.1-8.el8_10.i686",
		}
		cves := map[string]VulnerabilityDetail{}
		updateCves(cves, "CVE-2020-36242", pkg, nil, cpe, &py39, "", true)
		updateCves(cves, "CVE-2020-36242", i686, nil, cpe, &py39, "", true)

		require.Len(t, cves["CVE-2020-36242"].Affected, 1)
	})
}
