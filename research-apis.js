import ZAI from 'z-ai-web-dev-sdk';

async function researchCybersecurityAPIs() {
  try {
    const zai = await ZAI.create();

    const searchQuery = "best cybersecurity APIs for file URL hash scanning 2024 VirusTotal Hybrid Analysis Google Safe Browsing comparison";
    
    const searchResult = await zai.functions.invoke("web_search", {
      query: searchQuery,
      num: 15
    });

    console.log('Cybersecurity API Research Results:');
    console.log('=====================================');
    
    searchResult.forEach((result, index) => {
      console.log(`\n${index + 1}. ${result.name}`);
      console.log(`   URL: ${result.url}`);
      console.log(`   Snippet: ${result.snippet}`);
      console.log(`   Host: ${result.host_name}`);
      console.log('---');
    });

    // Additional search for specific API comparisons
    const comparisonQuery = "VirusTotal vs Hybrid Analysis vs MetaDefender vs Any Run API comparison 2024 pricing features";
    const comparisonResult = await zai.functions.invoke("web_search", {
      query: comparisonQuery,
      num: 10
    });

    console.log('\n\nAPI Comparison Results:');
    console.log('========================');
    
    comparisonResult.forEach((result, index) => {
      console.log(`\n${index + 1}. ${result.name}`);
      console.log(`   URL: ${result.url}`);
      console.log(`   Snippet: ${result.snippet}`);
      console.log(`   Host: ${result.host_name}`);
      console.log('---');
    });

  } catch (error) {
    console.error('Research failed:', error.message);
  }
}

researchCybersecurityAPIs();