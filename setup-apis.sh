#!/bin/bash

# Cybersecurity API Setup Script
# This script helps you set up the required API keys for the cybersecurity scanner

echo "🛡️  Cybersecurity Scanner API Setup"
echo "=================================="
echo ""

# Check if .env.local exists
if [ -f ".env.local" ]; then
    echo "✅ .env.local file already exists"
    echo ""
    read -p "Do you want to overwrite it? (y/N): " overwrite
    if [[ $overwrite != "y" && $overwrite != "Y" ]]; then
        echo "Setup cancelled. Your existing .env.local file was preserved."
        exit 0
    fi
fi

# Copy from example if it exists
if [ -f ".env.local.example" ]; then
    cp .env.local.example .env.local
    echo "✅ Created .env.local from template"
else
    # Create basic .env.local
    cat > .env.local << EOF
# Cybersecurity API Keys
# Copy this file to .env.local and replace with your actual API keys

# Google Safe Browsing API v4
# Go to: https://developers.google.com/safe-browsing/v4/get-started
GOOGLE_SAFE_BROWSING_API_KEY=your_google_safe_browsing_api_key_here

# OPSWAT MetaDefender Cloud API
# Go to: https://metadefender.opswat.com/ to sign up and get API key
OPSWAT_METADEFENDER_API_KEY=your_opswat_metadefender_api_key_here

# Hybrid Analysis API (Falcon Sandbox)
# Go to: https://hybrid-analysis.com/ to sign up and get API key
HYBRID_ANALYSIS_API_KEY=your_hybrid_analysis_api_key_here

# VirusTotal Public API v3
# Go to: https://www.virustotal.com/gui/my-apikey to get your API key
VIRUSTOTAL_API_KEY=your_virustotal_api_key_here

# API Configuration
API_TIMEOUT=30000
MAX_FILE_SIZE=52428800  # 50MB in bytes
RATE_LIMIT_REQUESTS_PER_MINUTE=4
EOF
    echo "✅ Created .env.local file"
fi

echo ""
echo "📋 Next Steps:"
echo "============="
echo ""
echo "1. Get your API keys from these providers:"
echo ""
echo "   🔍 Google Safe Browsing API v4 (FREE, unlimited)"
echo "   → https://developers.google.com/safe-browsing/v4/get-started"
echo ""
echo "   🛡️  OPSWAT MetaDefender Cloud API (Free tier: 100 scans/month)"
echo "   → https://metadefender.opswat.com/"
echo ""
echo "   🧪 Hybrid Analysis API (Free tier: 5 analyses/day)"
echo "   → https://hybrid-analysis.com/"
echo ""
echo "   🦠 VirusTotal Public API v3 (Free tier: 500 requests/day)"
echo "   → https://www.virustotal.com/gui/my-apikey"
echo ""
echo "2. Edit .env.local and replace the placeholder values with your actual API keys"
echo ""
echo "3. Restart your development server:"
echo "   npm run dev"
echo ""
echo "4. Test the scanning features in the application"
echo ""
echo "📖 For detailed instructions, see API_SETUP_GUIDE.md"
echo ""
echo "🚀 Happy scanning!"