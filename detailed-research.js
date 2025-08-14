import ZAI from 'z-ai-web-dev-sdk';

async function detailedAPIResearch() {
  try {
    const zai = await ZAI.create();

    // Research specific APIs in detail
    const queries = [
      "VirusTotal API v3 documentation pricing features limits 2024",
      "Hybrid Analysis API documentation pricing features limits 2024",
      "Google Safe Browsing API v4 documentation pricing features 2024",
      "OPSWAT MetaDefender API documentation pricing features 2024",
      "ANY.RUN API documentation pricing features 2024"
    ];

    for (let i = 0; i < queries.length; i++) {
      console.log(`\n\n=== Researching ${queries[i].split(' ')[0]} ===`);
      
      const searchResult = await zai.functions.invoke("web_search", {
        query: queries[i],
        num: 5
      });

      searchResult.forEach((result, index) => {
        console.log(`\n${index + 1}. ${result.name}`);
        console.log(`   URL: ${result.url}`);
        console.log(`   Snippet: ${result.snippet}`);
        console.log(`   Host: ${result.host_name}`);
      });
    }

    // Additional research for free tier comparisons
    console.log('\n\n=== FREE TIER COMPARISON ===');
    const freeTierQuery = "VirusTotal Hybrid Analysis Google Safe Browsing free tier API limits comparison 2024";
    const freeTierResult = await zai.functions.invoke("web_search", {
      query: freeTierQuery,
      num: 8
    });

    freeTierResult.forEach((result, index) => {
      console.log(`\n${index + 1}. ${result.name}`);
      console.log(`   URL: ${result.url}`);
      console.log(`   Snippet: ${result.snippet}`);
      console.log(`   Host: ${result.host_name}`);
    });

  } catch (error) {
    console.error('Detailed research failed:', error.message);
  }
}

detailedAPIResearch();