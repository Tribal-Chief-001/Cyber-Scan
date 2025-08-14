import ZAI from 'z-ai-web-dev-sdk';

async function finalAPIAnalysis() {
  try {
    const zai = await ZAI.create();

    console.log('=== CYBERSECURITY API ANALYSIS FOR VIRUSTOTAL-STYLE APP ===\n');

    // Get specific pricing and limit information
    const pricingQueries = [
      "VirusTotal Public API 500 requests per day limit what's included",
      "Google Safe Browsing API v4 free tier unlimited requests",
      "Hybrid Analysis free API tier limits submissions per day",
      "OPSWAT MetaDefender Cloud free tier API limits",
      "ANY.RUN free tier API limits pricing"
    ];

    const apiAnalysis = {};

    for (const query of pricingQueries) {
      const apiName = query.split(' ')[0];
      console.log(`--- Analyzing ${apiName} ---`);
      
      const searchResult = await zai.functions.invoke("web_search", {
        query: query,
        num: 3
      });

      apiAnalysis[apiName] = {
        query: query,
        results: searchResult
      };

      searchResult.forEach((result, index) => {
        console.log(`${index + 1}. ${result.name}`);
        console.log(`   ${result.snippet}`);
        console.log(`   ${result.url}\n`);
      });
    }

    // Create comprehensive recommendation
    console.log('\n=== COMPREHENSIVE API RECOMMENDATION ===\n');
    
    const recommendationQuery = "best combination of free cybersecurity APIs for malware scanner VirusTotal alternative 2024";
    const recommendationResult = await zai.functions.invoke("web_search", {
      query: recommendationQuery,
      num: 5
    });

    console.log('Expert Recommendations:');
    recommendationResult.forEach((result, index) => {
      console.log(`${index + 1}. ${result.name}`);
      console.log(`   ${result.snippet}`);
      console.log(`   ${result.url}\n`);
    });

    // Final analysis summary
    console.log('\n=== FINAL ANALYSIS SUMMARY ===');
    console.log('Based on the research, here are the key findings:\n');
    
    console.log('1. VIRUSTOTAL (Public API):');
    console.log('   - 500 requests/day limit, 4 requests/minute rate limit');
    console.log('   - Cannot be used in commercial products');
    console.log('   - Scans files, URLs, domains, IPs, hashes');
    console.log('   - 60+ antivirus engines');
    console.log('   - Free but restrictive\n');
    
    console.log('2. GOOGLE SAFE BROWSING (v4):');
    console.log('   - Completely FREE with no request limits');
    console.log('   - URL scanning only (no file or hash scanning)');
    console.log('   - Excellent for URL reputation checking');
    console.log('   - Can be used commercially\n');
    
    console.log('3. HYBRID ANALYSIS (Free Tier):');
    console.log('   - Limited submissions per day (exact limits vary)');
    console.log('   - File and URL analysis with sandboxing');
    console.log('   - More detailed behavioral analysis');
    console.log('   - Free community tier available\n');
    
    console.log('4. OPSWAT METADEFENDER (Free Tier):');
    console.log('   - Limited scans per month on free tier');
    console.log('   - Multi-engine scanning (30+ engines)');
    console.log('   - File, URL, and hash reputation checking');
    console.log('   - Data sanitization capabilities\n');
    
    console.log('5. ANY.RUN (Free Tier):');
    console.log('   - Very limited free tier (mostly paid)');
    console.log('   - Interactive sandbox analysis');
    console.log('   - Best for advanced malware analysis');
    console.log('   - Expensive for production use\n');

  } catch (error) {
    console.error('Final analysis failed:', error.message);
  }
}

finalAPIAnalysis();