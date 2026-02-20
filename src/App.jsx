import React, { useState, useEffect } from 'react';
import { ShieldCheck, AlertTriangle, UploadCloud, Search, FileText, CheckCircle, XCircle, ChevronDown, ChevronUp, Loader2, Clock, ExternalLink, Package, Archive } from 'lucide-react';

export default function App() {
  const [activeTab, setActiveTab] = useState('single');
  
  // Single Check State
  const [name, setName] = useState('');
  const [version, setVersion] = useState('');
  const [singleResult, setSingleResult] = useState(null);
  const [singleLoading, setSingleLoading] = useState(false);

  // Autocomplete State
  const [suggestions, setSuggestions] = useState([]);
  const [showSuggestions, setShowSuggestions] = useState(false);
  const [isSearchingSuggestions, setIsSearchingSuggestions] = useState(false);

  // Bulk Check State
  const [bulkResults, setBulkResults] = useState([]);
  const [bulkLoading, setBulkLoading] = useState(false);
  const [expandedRow, setExpandedRow] = useState(null);
  const [bulkWarning, setBulkWarning] = useState('');

  // Helper: Extract version from name if provided together
  const extractPackageInfo = (inputName, inputVersion) => {
    let finalName = inputName.trim();
    let finalVersion = inputVersion ? inputVersion.trim() : '';

    if (!finalVersion) {
      const spaceParts = finalName.split(' ');
      if (spaceParts.length > 1) {
        finalVersion = spaceParts.pop();
        finalName = spaceParts.join(' ');
      } else {
        const atIndex = finalName.lastIndexOf('@');
        if (atIndex > 0) { 
          finalVersion = finalName.substring(atIndex + 1);
          finalName = finalName.substring(0, atIndex);
        }
      }
    }
    return { name: finalName, version: finalVersion };
  };

  // Autocomplete Effect (Debounced API calls to NPM and NuGet)
  useEffect(() => {
    const fetchSuggestions = async (query) => {
      setIsSearchingSuggestions(true);
      try {
        const { name: searchName } = extractPackageInfo(query, '');
        if (!searchName) return;

        // Query NPM and NuGet public APIs concurrently
        const [npmRes, nugetRes] = await Promise.allSettled([
          fetch(`https://registry.npmjs.org/-/v1/search?text=${searchName}&size=4`),
          fetch(`https://api-v2v3search-0.nuget.org/autocomplete?q=${searchName}&take=4`)
        ]);

        let newSuggestions = [];
        
        // Parse NPM results
        if (npmRes.status === 'fulfilled' && npmRes.value.ok) {
          const npmData = await npmRes.value.json();
          newSuggestions = [...newSuggestions, ...npmData.objects.map(o => ({ name: o.package.name, type: 'npm' }))];
        }
        
        // Parse NuGet results
        if (nugetRes.status === 'fulfilled' && nugetRes.value.ok) {
          const nugetData = await nugetRes.value.json();
          newSuggestions = [...newSuggestions, ...nugetData.data.map(name => ({ name, type: 'nuget' }))];
        }

        // Deduplicate
        const unique = Array.from(new Set(newSuggestions.map(s => s.name)))
          .map(name => newSuggestions.find(s => s.name === name));
          
        setSuggestions(unique.slice(0, 6)); // Show top 6 combined
      } catch (e) {
        console.error("Autocomplete error:", e);
      } finally {
        setIsSearchingSuggestions(false);
      }
    };

    const timeoutId = setTimeout(() => {
      if (name.length > 2 && showSuggestions) {
        fetchSuggestions(name);
      } else {
        setSuggestions([]);
      }
    }, 300); // 300ms debounce to prevent API spam

    return () => clearTimeout(timeoutId);
  }, [name, showSuggestions]);

  // Helper: Map package names to endoflife.date slugs
  const getEolSlug = (pkgName) => {
    const lower = pkgName.toLowerCase();
    
    // .NET ecosystem
    if (lower.includes('aspnet') || lower.startsWith('microsoft.') || lower.startsWith('system.')) return 'dotnet';
    
    // Java ecosystem
    if (lower.includes('spring-boot')) return 'spring-boot';
    
    // JS/TS ecosystem
    if (lower.startsWith('@angular/')) return 'angular';
    if (lower.startsWith('@nestjs/')) return 'nestjs';
    if (lower.startsWith('@babel/')) return 'babel';
    
    return lower.split('/').pop();
  };

  // Core API Function
  const checkSoftware = async (pkgName, pkgVersion, isBulk = false) => {
    try {
      let foundInRegistry = false; // NEW: Track if we actually prove this software exists

      // OSV API requires both package name and ecosystem. 
      // Since we don't strictly know the ecosystem, we use the batch API to query the most common ones at once.
      const ecosystems = ['npm', 'PyPI', 'NuGet', 'Maven', 'Go', 'RubyGems', 'crates.io', 'Packagist', 'Hex', 'Pub'];
      
      const queries = ecosystems.map(eco => {
        const q = { package: { name: pkgName, ecosystem: eco } };
        if (pkgVersion && pkgVersion !== 'Any') q.version = pkgVersion;
        return q;
      });

      const response = await fetch('https://api.osv.dev/v1/querybatch', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ queries })
      });
      
      if (!response.ok) {
        const errText = await response.text();
        console.error("OSV API Error:", response.status, errText);
        throw new Error(`API Error: ${response.status}`);
      }
      
      const batchData = await response.json();
      
      // Aggregate vulnerabilities from all matched ecosystems
      let allVulns = [];
      if (batchData.results) {
        batchData.results.forEach(res => {
          if (res.vulns) {
            allVulns = [...allVulns, ...res.vulns];
          }
        });
      }
      
      // Deduplicate vulnerabilities by ID
      const uniqueVulns = Array.from(new Map(allVulns.map(v => [v.id, v])).values());
      const data = { vulns: uniqueVulns };

      // Check for historical bug reports if this specific version is safe
      let historicalBugs = 0;
      if (pkgVersion && pkgVersion !== 'Any' && data.vulns.length === 0) {
        try {
          const histQueries = ecosystems.map(eco => ({ package: { name: pkgName, ecosystem: eco } }));
          const histRes = await fetch('https://api.osv.dev/v1/querybatch', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ queries: histQueries })
          });
          if (histRes.ok) {
            const histBatch = await histRes.json();
            let allHistVulns = [];
            if (histBatch.results) {
              histBatch.results.forEach(res => {
                if (res.vulns) allHistVulns = [...allHistVulns, ...res.vulns];
              });
            }
            const uniqueHist = new Set(allHistVulns.map(v => v.id));
            historicalBugs = uniqueHist.size;
            if (historicalBugs > 0) foundInRegistry = true;
          }
        } catch (e) {
          console.log("Failed to fetch historical bugs", e);
        }
      }
      data.historicalBugs = historicalBugs;

      // Check EOL Status using endoflife.date API
      let eolInfo = null;
      let upgradeInfo = null; 
      
      if (pkgVersion && pkgVersion !== 'Any') {
        try {
          const slug = getEolSlug(pkgName);
          const eolRes = await fetch(`https://endoflife.date/api/${slug}.json`);
          
          if (eolRes.ok) {
            foundInRegistry = true;
            const cycles = await eolRes.json();
            const matchedCycle = cycles.find(c => pkgVersion === c.cycle || pkgVersion.startsWith(c.cycle + '.') || pkgVersion.startsWith(c.cycle + '-'));
            
            if (matchedCycle) {
              const eol = matchedCycle.eol;
              let isEol = false;
              
              if (eol === true) isEol = true;
              if (typeof eol === 'string') {
                isEol = new Date() > new Date(eol);
              }
              
              if (isEol) {
                eolInfo = { isEol: true, cycle: matchedCycle.cycle, eolDate: eol === true ? 'unknown date' : eol };
              }
            }

            if (cycles.length > 0) {
              const latestOverall = cycles[0]; 
              
              if (matchedCycle) {
                if (matchedCycle.latest && matchedCycle.latest !== pkgVersion) {
                  upgradeInfo = `You are using version ${pkgVersion}. A newer patch update (${matchedCycle.latest}) is available for your release cycle (${matchedCycle.cycle}).`;
                } else if (latestOverall.cycle !== matchedCycle.cycle) {
                  upgradeInfo = `You are on the latest patch for cycle ${matchedCycle.cycle}. However, a newer major release cycle (${latestOverall.cycle}) is available.`;
                } else {
                  upgradeInfo = `You are using the latest version (${pkgVersion}) of the newest release cycle. Great job keeping your software up to date!`;
                }
              } else {
                upgradeInfo = `The latest known stable version for this software is ${latestOverall.latest || latestOverall.cycle}. Verify your version against this to ensure optimal security.`;
              }
            }
          }
        } catch (e) {
          console.log("EOL check unsupported for this package or failed", e);
        }
      }
      data.eolInfo = eolInfo;

      // NEW: Package Health & Maintenance Check (NPM, NuGet, PyPI)
      let healthInfo = { isDeprecated: false, isAbandoned: false, reason: '', lastUpdate: null, latestVersion: null };
      
      try {
          // Check NPM
          const npmRes = await fetch(`https://registry.npmjs.org/${pkgName}`);
          if (npmRes.ok) {
              foundInRegistry = true;
              const npmData = await npmRes.json();
              healthInfo.latestVersion = npmData['dist-tags']?.latest;
              if (npmData.time && npmData.time.modified) {
                  healthInfo.lastUpdate = new Date(npmData.time.modified);
              }
              const versionToCheck = (pkgVersion && pkgVersion !== 'Any' && npmData.versions[pkgVersion]) ? pkgVersion : (npmData['dist-tags']?.latest);
              if (versionToCheck && npmData.versions[versionToCheck]?.deprecated) {
                  healthInfo.isDeprecated = true;
                  healthInfo.reason = npmData.versions[versionToCheck].deprecated;
              }
          } else {
              // Check PyPI
              const pypiRes = await fetch(`https://pypi.org/pypi/${pkgName}/json`);
              if (pypiRes.ok) {
                  foundInRegistry = true;
                  const pypiData = await pypiRes.json();
                  healthInfo.latestVersion = pypiData.info?.version;
                  const releases = pypiData.releases;
                  const latestVer = pypiData.info?.version;
                  if (releases && latestVer && releases[latestVer] && releases[latestVer].length > 0) {
                      healthInfo.lastUpdate = new Date(releases[latestVer][0].upload_time);
                  }
                  if (pkgVersion && pkgVersion !== 'Any' && releases[pkgVersion] && releases[pkgVersion][0]?.yanked) {
                      healthInfo.isDeprecated = true;
                      healthInfo.reason = "This version has been yanked (deprecated/removed) by the author.";
                  }
              } else {
                  // Check NuGet
                  const nugetSearch = await fetch(`https://api-v2v3search-0.nuget.org/query?q=PackageId:${pkgName}&take=1`);
                  if (nugetSearch.ok) {
                      const nugetData = await nugetSearch.json();
                      if (nugetData.data && nugetData.data.length > 0 && nugetData.data[0].id.toLowerCase() === pkgName.toLowerCase()) {
                          foundInRegistry = true;
                          const pkg = nugetData.data[0];
                          healthInfo.latestVersion = pkg.version;
                          if (pkg.deprecation) {
                              healthInfo.isDeprecated = true;
                              healthInfo.reason = (pkg.deprecation.reasons || []).join(', ') + (pkg.deprecation.message ? ` - ${pkg.deprecation.message}` : '');
                          }
                          
                          // Fetch NuGet dates to determine abandonment
                          const nugetRegRes = await fetch(`https://api.nuget.org/v3/registration5-gz-semver2/${pkgName.toLowerCase()}/index.json`);
                          if (nugetRegRes.ok) {
                              const regData = await nugetRegRes.json();
                              let latestDate = new Date('2000-01-01');
                              if (regData.items) {
                                  for (const page of regData.items) {
                                      if (page.items) {
                                          for (const item of page.items) {
                                              if (item.catalogEntry && item.catalogEntry.published) {
                                                  const pubDate = new Date(item.catalogEntry.published);
                                                  // 1900 is NuGet's placeholder for unlisted/deleted packages
                                                  if (pubDate.getFullYear() > 1900 && pubDate > latestDate) {
                                                      latestDate = pubDate;
                                                  }
                                              }
                                          }
                                      }
                                  }
                              }
                              if (latestDate.getFullYear() > 2000) {
                                  healthInfo.lastUpdate = latestDate;
                              }
                          }
                      }
                  }
              }
          }
          
          // Calculate Abandonment (No updates in > 4 years)
          if (healthInfo.lastUpdate) {
              const fourYearsAgo = new Date();
              fourYearsAgo.setFullYear(fourYearsAgo.getFullYear() - 4);
              if (healthInfo.lastUpdate < fourYearsAgo) {
                  healthInfo.isAbandoned = true;
                  if (!healthInfo.reason) {
                      healthInfo.reason = `Package has not been updated since ${healthInfo.lastUpdate.getFullYear()}. Unmaintained packages are highly vulnerable to unpatched security exploits.`;
                  }
              }
          }

          // Generate specific registry-based upgrade recommendations
          if (pkgVersion && pkgVersion !== 'Any' && healthInfo.latestVersion && pkgVersion !== healthInfo.latestVersion) {
              upgradeInfo = `Update - Upgrade to a newer release (e.g. ${healthInfo.latestVersion}) to mitigate older transitive dependency vulnerabilities.`;
          }

      } catch (e) {
          console.log("Package health check failed", e);
      }

      // NEW: National Vulnerability Database (NVD) Fallback for Standalone Apps
      let isUnknown = false;
      if (!foundInRegistry && data.vulns.length === 0) {
          if (!isBulk) {
              try {
                  // NVD keyword search to catch apps like DBeaver, Chrome, etc.
                  const nvdRes = await fetch(`https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=${encodeURIComponent(pkgName)}&resultsPerPage=5`);
                  if (nvdRes.ok) {
                      const nvdData = await nvdRes.json();
                      if (nvdData.vulnerabilities && nvdData.vulnerabilities.length > 0) {
                          const nvdVulns = nvdData.vulnerabilities.map(v => {
                              const cve = v.cve;
                              return {
                                  id: cve.id,
                                  summary: 'National Vulnerability Database Match',
                                  details: cve.descriptions?.find(d => d.lang === 'en')?.value || 'No description available.',
                                  references: cve.references?.map(r => ({ url: r.url })) || [],
                                  isNVD: true
                              };
                          });
                          data.vulns = [...data.vulns, ...nvdVulns];
                      } else {
                          isUnknown = true; // Not in code registries, and 0 hits in NVD
                      }
                  } else {
                      isUnknown = true; // NVD Rate limit hit or failed
                  }
              } catch (e) {
                  console.log("NVD Fallback failed", e);
                  isUnknown = true;
              }
          } else {
              isUnknown = true; // Skip NVD in bulk mode to avoid 429 IP bans
          }
      }

      data.isUnknown = isUnknown;
      data.healthInfo = healthInfo;
      data.upgradeInfo = upgradeInfo; 

      return data;
    } catch (error) {
      console.error(error);
      return { error: 'Failed to fetch data' };
    }
  };

  const getRecommendation = (vuln) => {
    if (vuln.isNVD) return "Review the NVD advisory for specific affected versions, patches, and mitigation steps.";
    
    let fixedVer = null;
    vuln.affected?.forEach(aff => {
      aff.ranges?.forEach(range => {
        range.events?.forEach(ev => {
          if (ev.fixed) fixedVer = ev.fixed;
        });
      });
    });
    return fixedVer ? `Upgrade to patched version: ${fixedVer}` : "Check vendor advisories for mitigation or alternatives.";
  };

  const handleSingleCheck = async (e) => {
    e.preventDefault();
    if (!name) return; 
    setSingleLoading(true);
    setSingleResult(null);
    setShowSuggestions(false);
    
    const { name: parsedName, version: parsedVersion } = extractPackageInfo(name, version);
    
    const data = await checkSoftware(parsedName, parsedVersion, false);
    setSingleResult({ name: parsedName, version: parsedVersion || 'Any', data });
    setSingleLoading(false);
  };

  const handleFileUpload = async (e) => {
    const file = e.target.files[0];
    if (!file) return;

    setBulkLoading(true);
    setBulkResults([]);
    setBulkWarning('');

    const reader = new FileReader();
    reader.onload = async (event) => {
      const text = event.target.result;
      const allRows = text.split('\n').map(row => row.trim()).filter(row => row);
      
      let rowsToProcess = allRows;
      if (allRows.length > 151) { 
        setBulkWarning(`File too large (${allRows.length} rows). Only the first 150 items were processed to ensure browser stability.`);
        rowsToProcess = allRows.slice(0, 151);
      }
      
      const results = [];
      for (let i = 0; i < rowsToProcess.length; i++) {
        const cols = rowsToProcess[i].split(',').map(c => c.trim());
        if (cols.length >= 1) { 
          const rawName = cols[0];
          const rawVer = cols.length > 1 ? cols[1] : '';
          
          if (rawName.toLowerCase().includes('name') && i === 0) continue;
          
          const { name: pkgName, version: pkgVer } = extractPackageInfo(rawName, rawVer);
          const data = await checkSoftware(pkgName, pkgVer, true); // True to skip NVD
          results.push({ id: i, name: pkgName, version: pkgVer || 'Any', data });
          
          if (results.length >= 150) break; // Hard stop at 150
        }
      }
      setBulkResults(results);
      setBulkLoading(false);
    };
    reader.readAsText(file);
    e.target.value = null; 
  };

  const isSafe = (data) => !data.error && !data.isUnknown && (!data.vulns || data.vulns.length === 0) && !data.eolInfo?.isEol && !data.healthInfo?.isDeprecated && !data.healthInfo?.isAbandoned;

  return (
    <div className="min-h-screen bg-slate-50 text-slate-800 font-sans selection:bg-blue-200">
      <nav className="bg-slate-900 text-white p-4 shadow-lg">
        <div className="max-w-5xl mx-auto flex items-center gap-3">
          <ShieldCheck className="w-8 h-8 text-blue-400" />
          <h1 className="text-xl font-bold tracking-tight">VulnCheck Scanner</h1>
        </div>
      </nav>

      <main className="max-w-5xl mx-auto p-6 mt-6">
        <div className="flex space-x-2 bg-slate-200/50 p-1 rounded-xl mb-8 w-max mx-auto sm:mx-0">
          <button 
            onClick={() => setActiveTab('single')}
            className={`px-6 py-2.5 rounded-lg font-medium text-sm transition-all flex items-center gap-2 ${activeTab === 'single' ? 'bg-white shadow-sm text-slate-900' : 'text-slate-500 hover:text-slate-700 hover:bg-slate-200'}`}
          >
            <Search className="w-4 h-4" /> Single Check
          </button>
          <button 
            onClick={() => setActiveTab('bulk')}
            className={`px-6 py-2.5 rounded-lg font-medium text-sm transition-all flex items-center gap-2 ${activeTab === 'bulk' ? 'bg-white shadow-sm text-slate-900' : 'text-slate-500 hover:text-slate-700 hover:bg-slate-200'}`}
          >
            <FileText className="w-4 h-4" /> Bulk CSV Upload <span className="text-xs font-normal opacity-70 ml-1 tracking-tight">(Max 150 rows)</span>
          </button>
        </div>

        {activeTab === 'single' && (
          <div className="bg-white p-8 rounded-2xl shadow-sm border border-slate-100">
            <h2 className="text-2xl font-semibold mb-6">Check a single package</h2>
            
            <form onSubmit={handleSingleCheck} className="flex flex-col sm:flex-row gap-4">
              <div className="flex-1 relative">
                <label className="block text-sm font-medium text-slate-500 mb-1">Software / Package Name</label>
                <div className="relative">
                  <input 
                    type="text" 
                    value={name} 
                    onChange={(e) => {
                      setName(e.target.value);
                      setShowSuggestions(true);
                    }} 
                    onFocus={() => setShowSuggestions(true)}
                    onBlur={() => setTimeout(() => setShowSuggestions(false), 200)}
                    placeholder="e.g. lodash, express@4.17.1, Microsoft.Extensions..." 
                    className="w-full px-4 py-3 rounded-xl border border-slate-200 focus:outline-none focus:ring-2 focus:ring-blue-500 focus:border-transparent transition-all pr-10"
                    required
                    autoComplete="off"
                  />
                  {isSearchingSuggestions && (
                    <Loader2 className="w-4 h-4 text-slate-400 animate-spin absolute right-4 top-4" />
                  )}
                </div>

                {/* Autocomplete Dropdown */}
                {showSuggestions && suggestions.length > 0 && (
                  <ul className="absolute z-20 w-full mt-2 bg-white border border-slate-200 rounded-xl shadow-xl max-h-64 overflow-y-auto overflow-x-hidden">
                    {suggestions.map((s, i) => (
                      <li 
                        key={`${s.name}-${i}`}
                        onMouseDown={() => {
                          setName(s.name);
                          setShowSuggestions(false);
                        }}
                        className="px-4 py-3 hover:bg-blue-50 cursor-pointer flex items-center gap-3 transition-colors border-b border-slate-50 last:border-0"
                      >
                        <Package className="w-4 h-4 text-slate-400 shrink-0" />
                        <span className="font-medium text-slate-700 truncate">{s.name}</span>
                        <span className={`text-[10px] font-bold px-2 py-0.5 rounded-full ml-auto shrink-0 uppercase tracking-wider ${s.type === 'npm' ? 'bg-red-100 text-red-700' : 'bg-blue-100 text-blue-700'}`}>
                          {s.type}
                        </span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              <div className="sm:w-1/3">
                <label className="block text-sm font-medium text-slate-500 mb-1">
                  Version <span className="font-normal text-slate-400">(Optional, improves accuracy)</span>
                </label>
                <input 
                  type="text" 
                  value={version} 
                  onChange={(e) => setVersion(e.target.value)} 
                  placeholder="e.g. 4.17.4" 
                  className="w-full px-4 py-3 rounded-xl border border-slate-200 focus:outline-none focus:ring-2 focus:ring-blue-500 focus:border-transparent transition-all"
                />
              </div>
              <div className="flex items-end">
                <button 
                  type="submit" 
                  disabled={singleLoading}
                  className="w-full sm:w-auto px-8 py-3 bg-blue-600 hover:bg-blue-700 text-white font-medium rounded-xl transition-colors disabled:opacity-70 flex items-center justify-center min-w-[140px]"
                >
                  {singleLoading ? <Loader2 className="w-5 h-5 animate-spin" /> : 'Check Now'}
                </button>
              </div>
            </form>

            {singleResult && (
              <div className="mt-10 animate-in fade-in slide-in-from-bottom-4 duration-500">
                <div className={`p-6 rounded-2xl border ${singleResult.data.error ? 'bg-amber-50 border-amber-100' : singleResult.data.isUnknown ? 'bg-slate-50 border-slate-200' : isSafe(singleResult.data) ? 'bg-emerald-50 border-emerald-100' : 'bg-red-50 border-red-100'}`}>
                  <div className="flex items-start justify-between">
                    <div>
                      <h3 className="text-lg font-medium text-slate-900">
                        {singleResult.name} <span className="text-slate-500 text-base">{singleResult.version !== 'Any' ? `v${singleResult.version}` : '(All Versions)'}</span>
                      </h3>
                      <p className={`mt-1 font-semibold flex items-center gap-2 ${singleResult.data.error ? 'text-amber-700' : singleResult.data.isUnknown ? 'text-slate-600' : isSafe(singleResult.data) ? 'text-emerald-700' : 'text-red-700'}`}>
                        {singleResult.data.error ? (
                          <><AlertTriangle className="w-5 h-5"/> Error - Could not fetch vulnerability data</>
                        ) : singleResult.data.isUnknown ? (
                          <><Search className="w-5 h-5"/> Unknown - Not found in databases</>
                        ) : isSafe(singleResult.data) ? (
                          <><CheckCircle className="w-5 h-5"/> Safe - No known vulnerabilities</>
                        ) : (
                          <><XCircle className="w-5 h-5"/> Unsafe - {singleResult.data.vulns?.length > 0 ? 'Vulnerabilities found' : singleResult.data.eolInfo?.isEol ? 'End of Life' : 'Unmaintained / Deprecated'}</>
                        )}
                      </p>
                    </div>
                  </div>

                  {!singleResult.data.error && singleResult.data.isUnknown && (
                    <div className="mt-6 bg-white rounded-xl p-5 border border-slate-200 shadow-sm">
                      <div className="flex items-center gap-2 mb-2">
                        <span className="px-2 py-1 bg-slate-100 text-slate-700 text-xs font-bold rounded flex items-center gap-1">
                          <Search className="w-3 h-3" /> NOT FOUND
                        </span>
                        <h4 className="font-semibold text-slate-800">Standalone App or Unknown Package</h4>
                      </div>
                      <p className="text-sm text-slate-600 mt-2">
                        We could not find <strong>{singleResult.name}</strong> in the standard open-source dependency registries (NPM, PyPI, NuGet) and the National Vulnerability Database returned zero exact matches.
                      </p>
                      <div className="mt-4 pt-4 border-t border-slate-100">
                        <h5 className="text-xs font-bold text-slate-500 uppercase tracking-wider mb-2">Manual Verification Recommended</h5>
                        <a 
                          href={`https://nvd.nist.gov/vuln/search/results?form_type=Basic&results_type=overview&query=${encodeURIComponent(singleResult.name)}&search_type=all`}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-2 px-4 py-2 bg-slate-900 hover:bg-slate-800 text-white text-sm font-medium rounded-lg transition-colors"
                        >
                          Search NVD Manually <ExternalLink className="w-4 h-4" />
                        </a>
                      </div>
                    </div>
                  )}

                  {!singleResult.data.error && isSafe(singleResult.data) && (
                    <div className="mt-6 bg-white rounded-xl p-5 border border-emerald-100 shadow-sm">
                      <h5 className="text-xs font-bold text-slate-500 uppercase tracking-wider mb-2">Security Best Practice</h5>
                      <div className="space-y-3">
                        <p className="text-sm font-medium text-slate-800 flex items-start gap-2">
                          <ShieldCheck className="w-5 h-5 text-emerald-500 mt-0.5 shrink-0" />
                          <span>
                            {singleResult.data.upgradeInfo 
                              ? singleResult.data.upgradeInfo 
                              : "Keep monitoring for new vulnerabilities. Using actively maintained and updated software is the best defense against zero-day threats."}
                          </span>
                        </p>
                        {singleResult.data.historicalBugs > 0 && (
                          <p className="text-sm font-medium text-slate-700 flex items-start gap-2 border-t border-emerald-50 pt-3">
                            <FileText className="w-5 h-5 text-slate-400 mt-0.5 shrink-0" />
                            <span>
                              <strong>Historical Bug Reports:</strong> This software has <strong>{singleResult.data.historicalBugs}</strong> known security bug reports across its other versions. Your version is currently safe, but staying aware of the software's history is recommended.
                            </span>
                          </p>
                        )}
                      </div>
                    </div>
                  )}

                  {!singleResult.data.error && !isSafe(singleResult.data) && (
                    <div className="mt-6 space-y-4">

                      {/* Health Warning (Deprecated/Abandoned) */}
                      {(singleResult.data.healthInfo?.isDeprecated || singleResult.data.healthInfo?.isAbandoned) && (
                        <div className="bg-white rounded-xl p-5 border border-red-200 shadow-sm">
                          <div className="flex items-center gap-2 mb-2">
                            <span className="px-2 py-1 bg-red-100 text-red-800 text-xs font-bold rounded flex items-center gap-1">
                              <Archive className="w-3 h-3" /> {singleResult.data.healthInfo.isDeprecated ? 'DEPRECATED' : 'ABANDONED'}
                            </span>
                            <h4 className="font-semibold text-slate-800">Package is Unmaintained</h4>
                          </div>
                          <p className="text-sm text-slate-600 mt-2">
                            {singleResult.data.healthInfo.reason}
                          </p>
                          <div className="mt-4 pt-4 border-t border-slate-100">
                            <h5 className="text-xs font-bold text-slate-500 uppercase tracking-wider mb-1">Recommendation</h5>
                            <p className="text-sm font-medium text-slate-800 flex items-center gap-2">
                              <AlertTriangle className="w-4 h-4 text-amber-500" />
                              Migrate to a modern, actively maintained alternative.
                            </p>
                          </div>
                        </div>
                      )}

                      {singleResult.data.eolInfo?.isEol && (
                        <div className="bg-white rounded-xl p-5 border border-red-200 shadow-sm">
                          <div className="flex items-center gap-2 mb-2">
                            <span className="px-2 py-1 bg-red-100 text-red-800 text-xs font-bold rounded flex items-center gap-1">
                              <Clock className="w-3 h-3" /> END OF LIFE
                            </span>
                            <h4 className="font-semibold text-slate-800">Software Version is Unsupported</h4>
                          </div>
                          <p className="text-sm text-slate-600 mt-2">
                            Version cycle <strong>{singleResult.data.eolInfo.cycle}</strong> reached its end-of-life on {singleResult.data.eolInfo.eolDate}. It no longer receives security updates.
                          </p>
                          <div className="mt-4 pt-4 border-t border-slate-100">
                            <h5 className="text-xs font-bold text-slate-500 uppercase tracking-wider mb-1">Recommendation</h5>
                            <p className="text-sm font-medium text-slate-800 flex items-center gap-2">
                              <AlertTriangle className="w-4 h-4 text-amber-500" />
                              Upgrade to a newer, actively supported major or minor release.
                            </p>
                          </div>
                        </div>
                      )}

                      {singleResult.data.vulns?.map((vuln, idx) => (
                        <div key={idx} className="bg-white rounded-xl p-5 border border-red-100 shadow-sm">
                          <div className="flex items-center gap-2 mb-2">
                            <span className="px-2 py-1 bg-red-100 text-red-800 text-xs font-bold rounded">
                              {vuln.aliases?.[0] || vuln.id}
                            </span>
                            <h4 className="font-semibold text-slate-800">{vuln.summary || 'Security Advisory'}</h4>
                          </div>
                          <p className="text-sm text-slate-600 mt-2 line-clamp-3">{vuln.details}</p>
                          
                          <div className="mt-4 pt-4 border-t border-slate-100">
                            <h5 className="text-xs font-bold text-slate-500 uppercase tracking-wider mb-1">Recommendation</h5>
                            <p className="text-sm font-medium text-slate-800 flex items-center gap-2">
                              <AlertTriangle className="w-4 h-4 text-amber-500" />
                              {getRecommendation(vuln)}
                            </p>
                          </div>
                          
                          {vuln.references && vuln.references.length > 0 && (
                            <div className="mt-3 pt-3 border-t border-slate-100">
                              <h5 className="text-xs font-bold text-slate-500 uppercase tracking-wider mb-2">References</h5>
                              <ul className="space-y-1.5">
                                {vuln.references.slice(0, 4).map((ref, i) => (
                                  <li key={i}>
                                    <a 
                                      href={ref.url} 
                                      target="_blank" 
                                      rel="noopener noreferrer" 
                                      className="text-xs text-blue-600 hover:text-blue-800 hover:underline flex items-center gap-1.5 truncate"
                                      title={ref.url}
                                    >
                                      <ExternalLink className="w-3 h-3 shrink-0" />
                                      <span className="truncate">{ref.url}</span>
                                    </a>
                                  </li>
                                ))}
                                {vuln.references.length > 4 && (
                                  <li className="text-xs text-slate-500 italic">
                                    + {vuln.references.length - 4} more references available
                                  </li>
                                )}
                              </ul>
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>
        )}

        {activeTab === 'bulk' && (
          <div className="bg-white p-8 rounded-2xl shadow-sm border border-slate-100">
            <h2 className="text-2xl font-semibold mb-2">Bulk CSV Analysis</h2>
            <p className="text-slate-500 mb-6">Upload a CSV file. It can have 1 column (<strong>Software Name with version</strong>) or 2 columns (<strong>Software Name</strong> and <strong>Version</strong>).</p>
            
            <div className="relative border-2 border-dashed border-slate-300 rounded-2xl p-10 hover:bg-slate-50 hover:border-blue-400 transition-colors text-center">
              <input 
                type="file" 
                accept=".csv" 
                onChange={handleFileUpload}
                className="absolute inset-0 w-full h-full opacity-0 cursor-pointer"
              />
              <UploadCloud className="w-12 h-12 text-slate-400 mx-auto mb-3" />
              <p className="text-slate-700 font-medium">Click to upload or drag and drop your CSV file here</p>
              <p className="text-sm text-slate-500 mt-1">Maximum 150 rows allowed for browser performance</p>
            </div>

            {bulkWarning && (
              <div className="mt-6 p-4 bg-amber-50 border border-amber-200 rounded-xl flex items-start gap-3 text-amber-800 animate-in fade-in duration-300">
                <AlertTriangle className="w-5 h-5 shrink-0 mt-0.5" />
                <p className="text-sm font-medium">{bulkWarning}</p>
              </div>
            )}

            {bulkLoading && (
              <div className="mt-8 text-center py-12">
                <Loader2 className="w-8 h-8 animate-spin text-blue-500 mx-auto mb-4" />
                <p className="text-slate-600 font-medium">Analyzing software against vulnerability databases...</p>
              </div>
            )}

            {!bulkLoading && bulkResults.length > 0 && (
              <div className="mt-8">
                <h3 className="text-lg font-semibold mb-4">Analysis Results ({bulkResults.length} items)</h3>
                <div className="overflow-hidden rounded-xl border border-slate-200 shadow-sm">
                  <table className="min-w-full divide-y divide-slate-200 text-left">
                    <thead className="bg-slate-50">
                      <tr>
                        <th className="px-6 py-4 text-sm font-semibold text-slate-600">Software</th>
                        <th className="px-6 py-4 text-sm font-semibold text-slate-600">Version</th>
                        <th className="px-6 py-4 text-sm font-semibold text-slate-600">Status</th>
                        <th className="px-6 py-4 text-sm font-semibold text-slate-600">Details</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100 bg-white">
                      {bulkResults.map((result) => {
                        const safe = isSafe(result.data);
                        const isExpanded = expandedRow === result.id;
                        
                        return (
                          <React.Fragment key={result.id}>
                            <tr className="hover:bg-slate-50 transition-colors">
                              <td className="px-6 py-4 font-medium text-slate-900">{result.name}</td>
                              <td className="px-6 py-4 text-slate-600">{result.version}</td>
                              <td className="px-6 py-4">
                                {result.data.error ? (
                                  <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-semibold bg-amber-100 text-amber-800">
                                    <AlertTriangle className="w-3.5 h-3.5" /> API Error
                                  </span>
                                ) : result.data.isUnknown ? (
                                  <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-semibold bg-slate-100 text-slate-700">
                                    <Search className="w-3.5 h-3.5" /> Unknown
                                  </span>
                                ) : safe ? (
                                  <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-semibold bg-emerald-100 text-emerald-800">
                                    <CheckCircle className="w-3.5 h-3.5" /> Safe
                                  </span>
                                ) : (
                                  <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-semibold bg-red-100 text-red-800">
                                    <XCircle className="w-3.5 h-3.5" /> Unsafe {result.data.eolInfo?.isEol && '(EOL)'} {(result.data.healthInfo?.isDeprecated || result.data.healthInfo?.isAbandoned) && '(Unmaintained)'} {result.data.vulns?.length > 0 && `(${result.data.vulns.length} CVEs)`}
                                  </span>
                                )}
                              </td>
                              <td className="px-6 py-4">
                                {!result.data.error && (
                                  <button 
                                    onClick={() => setExpandedRow(isExpanded ? null : result.id)}
                                    className="text-blue-600 hover:text-blue-800 text-sm font-medium flex items-center gap-1"
                                  >
                                    {result.data.isUnknown ? 'View Details' : safe ? 'View Suggestion' : 'View Report'} {isExpanded ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
                                  </button>
                                )}
                              </td>
                            </tr>
                            
                            {isExpanded && !result.data.error && (
                              <tr>
                                <td colSpan="4" className="bg-slate-50 px-6 py-6 border-b border-slate-200">
                                  <div className="space-y-4 max-w-4xl">

                                    {result.data.isUnknown && (
                                      <div className="bg-white rounded-lg p-4 border border-slate-200 shadow-sm">
                                        <div className="flex gap-2 mb-2">
                                          <span className="text-slate-700 font-bold text-sm flex items-center gap-1"><Search className="w-3 h-3" /> NOT FOUND:</span>
                                          <span className="font-medium text-sm text-slate-800">Standalone App or Unknown Package.</span>
                                        </div>
                                        <div className="text-sm text-slate-700 mt-2 bg-slate-50 p-3 rounded-md border border-slate-100 space-y-2">
                                          <p>We could not find this software in standard code registries. It may be a standalone desktop application.</p>
                                          <p className="pt-2 border-t border-slate-200 mt-2">
                                            <a href={`https://nvd.nist.gov/vuln/search/results?form_type=Basic&results_type=overview&query=${encodeURIComponent(result.name)}&search_type=all`} target="_blank" rel="noopener noreferrer" className="text-blue-600 hover:underline flex items-center gap-1">Search NVD Manually <ExternalLink className="w-3 h-3" /></a>
                                          </p>
                                        </div>
                                      </div>
                                    )}

                                    {safe && (
                                      <div className="bg-white rounded-lg p-4 border border-emerald-100 shadow-sm max-w-4xl">
                                        <div className="flex gap-2 mb-2">
                                          <span className="text-emerald-700 font-bold text-sm flex items-center gap-1"><ShieldCheck className="w-4 h-4" /> Best Practice:</span>
                                        </div>
                                        <div className="text-sm text-slate-700 mt-2 bg-slate-50 p-3 rounded-md border border-slate-100 space-y-2">
                                          <p>{result.data.upgradeInfo || "Keep monitoring for new vulnerabilities. Using actively maintained software is the best defense."}</p>
                                          {result.data.historicalBugs > 0 && (
                                            <p className="pt-2 border-t border-slate-200 mt-2">
                                              <strong className="text-slate-800">Historical Bug Reports:</strong> This package has <strong>{result.data.historicalBugs}</strong> known vulnerabilities in other versions.
                                            </p>
                                          )}
                                        </div>
                                      </div>
                                    )}
                                    
                                    {/* Bulk Health Warning */}
                                    {!safe && (result.data.healthInfo?.isDeprecated || result.data.healthInfo?.isAbandoned) && (
                                      <div className="bg-white rounded-lg p-4 border border-red-200 shadow-sm">
                                        <div className="flex gap-2 mb-2">
                                          <span className="text-red-700 font-bold text-sm flex items-center gap-1"><Archive className="w-3 h-3" /> {result.data.healthInfo.isDeprecated ? 'DEPRECATED' : 'ABANDONED'}:</span>
                                          <span className="font-medium text-sm text-slate-800">Package is unmaintained.</span>
                                        </div>
                                        <div className="text-sm text-slate-700 mt-2 bg-slate-50 p-3 rounded-md border border-slate-100 space-y-2">
                                          <p>{result.data.healthInfo.reason}</p>
                                          <p className="pt-2 border-t border-slate-200 mt-2">
                                            <strong>Recommendation: </strong> Migrate to a modern alternative.
                                          </p>
                                        </div>
                                      </div>
                                    )}

                                    {!safe && result.data.eolInfo?.isEol && (
                                      <div className="bg-white rounded-lg p-4 border border-red-200 shadow-sm">
                                        <div className="flex gap-2 mb-2">
                                          <span className="text-red-700 font-bold text-sm flex items-center gap-1"><Clock className="w-3 h-3" /> END OF LIFE:</span>
                                          <span className="font-medium text-sm text-slate-800">Version cycle {result.data.eolInfo.cycle} is no longer supported (since {result.data.eolInfo.eolDate}).</span>
                                        </div>
                                        <div className="text-sm text-slate-700 mt-2 bg-slate-50 p-3 rounded-md border border-slate-100">
                                          <strong>Recommendation: </strong> Upgrade to a newer, actively supported release.
                                        </div>
                                      </div>
                                    )}

                                    {!safe && result.data.vulns?.map((vuln, idx) => (
                                      <div key={idx} className="bg-white rounded-lg p-4 border border-red-100 shadow-sm">
                                        <div className="flex gap-2 mb-2">
                                          <span className="text-red-700 font-bold text-sm">
                                            {vuln.aliases?.[0] || vuln.id}:
                                          </span>
                                          <span className="font-medium text-sm text-slate-800">{vuln.summary || 'Security Vulnerability'}</span>
                                        </div>
                                        <div className="text-sm text-slate-700 mt-2 bg-slate-50 p-3 rounded-md border border-slate-100">
                                          <strong>Recommendation: </strong> {getRecommendation(vuln)}
                                        </div>

                                        {vuln.references && vuln.references.length > 0 && (
                                          <div className="mt-3 pt-2">
                                            <h5 className="text-xs font-bold text-slate-500 uppercase tracking-wider mb-1.5">References:</h5>
                                            <ul className="space-y-1">
                                              {vuln.references.slice(0, 3).map((ref, i) => (
                                                <li key={i}>
                                                  <a 
                                                    href={ref.url} 
                                                    target="_blank" 
                                                    rel="noopener noreferrer" 
                                                    className="text-xs text-blue-600 hover:text-blue-800 hover:underline flex items-center gap-1 truncate max-w-2xl"
                                                  >
                                                    <ExternalLink className="w-3 h-3 shrink-0" />
                                                    <span className="truncate">{ref.url}</span>
                                                  </a>
                                                </li>
                                              ))}
                                            </ul>
                                          </div>
                                        )}
                                      </div>
                                    ))}
                                  </div>
                                </td>
                              </tr>
                            )}
                          </React.Fragment>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </div>
        )}
      </main>
    </div>
  );
}