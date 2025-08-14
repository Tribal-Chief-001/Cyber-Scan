# 🔐 Cybersecurity API Setup Guide

This guide will help you set up the API keys needed for the cybersecurity scanning features.

## 📋 Required APIs

The application uses four cybersecurity APIs to provide comprehensive threat detection:

1. **Google Safe Browsing API v4** - URL scanning (Free, unlimited)
2. **OPSWAT MetaDefender Cloud API** - File/Hash scanning (Free tier available)
3. **Hybrid Analysis API** - Behavioral analysis (Free tier available)
4. **VirusTotal Public API v3** - Threat intelligence backup (Free tier available)

## 🚀 Step-by-Step Setup

### 1. Google Safe Browsing API v4

**Best for**: URL scanning and phishing detection
**Cost**: Free with generous limits
**Setup Time**: ~5 minutes

#### Steps:
1. Go to [Google Cloud Console](https://console.cloud.google.com/)
2. Create a new project or select an existing one
3. Enable the **Safe Browsing API**:
   - Navigate to "APIs & Services" > "Library"
   - Search for "Safe Browsing API"
   - Click "Enable"
4. Create API credentials:
   - Go to "APIs & Services" > "Credentials"
   - Click "Create Credentials" > "API key"
   - Copy your API key
5. Add to `.env.local`:
   ```bash
   GOOGLE_SAFE_BROWSING_API_KEY=your_google_api_key_here
   ```

### 2. OPSWAT MetaDefender Cloud API

**Best for**: Multi-engine file and hash scanning
**Cost**: Free tier (100 scans/month)
**Setup Time**: ~10 minutes

#### Steps:
1. Go to [OPSWAT MetaDefender](https://metadefender.opswat.com/)
2. Click "Sign Up" and create an account
3. Verify your email address
4. Log in and navigate to your account dashboard
5. Find your API key in the account settings
6. Add to `.env.local`:
   ```bash
   OPSWAT_METADEFENDER_API_KEY=your_opswat_api_key_here
   ```

### 3. Hybrid Analysis API (Falcon Sandbox)

**Best for**: Behavioral malware analysis
**Cost**: Free tier (limited analysis per day)
**Setup Time**: ~10 minutes

#### Steps:
1. Go to [Hybrid Analysis](https://hybrid-analysis.com/)
2. Click "Register" and create an account
3. Verify your email address
4. Log in and go to your profile settings
5. Find your API key in the "API" section
6. Add to `.env.local`:
   ```bash
   HYBRID_ANALYSIS_API_KEY=your_hybrid_analysis_api_key_here
   ```

### 4. VirusTotal Public API v3

**Best for**: Comprehensive threat intelligence backup
**Cost**: Free tier (limited requests/day)
**Setup Time**: ~5 minutes

#### Steps:
1. Go to [VirusTotal](https://www.virustotal.com/)
2. Click "Sign Up" and create an account
3. Verify your email address
4. Log in and go to your profile
5. Click on "My API key" in the right sidebar
6. Copy your API key
7. Add to `.env.local`:
   ```bash
   VIRUSTOTAL_API_KEY=your_virustotal_api_key_here
   ```

## 🔧 Configuration

### Update Environment Variables

1. Open your `.env.local` file
2. Replace the placeholder values with your actual API keys:
   ```bash
   # Google Safe Browsing API v4
   GOOGLE_SAFE_BROWSING_API_KEY=your_actual_google_key_here
   
   # OPSWAT MetaDefender Cloud API
   OPSWAT_METADEFENDER_API_KEY=your_actual_opswat_key_here
   
   # Hybrid Analysis API
   HYBRID_ANALYSIS_API_KEY=your_actual_hybrid_analysis_key_here
   
   # VirusTotal Public API v3
   VIRUSTOTAL_API_KEY=your_actual_virustotal_key_here
   
   # API Configuration (optional adjustments)
   API_TIMEOUT=30000
   MAX_FILE_SIZE=52428800  # 50MB in bytes
   RATE_LIMIT_REQUESTS_PER_MINUTE=4
   ```

### Restart the Development Server

After updating your API keys, restart the development server:

```bash
# Stop the current server (Ctrl+C)
# Start again with the new environment variables
npm run dev
```

## ✅ Testing Your Setup

After setting up the API keys, test each scanning feature:

### 1. Test URL Scanning
1. Open the application in your browser
2. Click on the "URL Scanner" tab
3. Enter a safe URL (e.g., `https://google.com`)
4. Click "Scan URL"
5. Verify you get results (should show "Safe" or similar)

### 2. Test File Scanning
1. Click on the "File Scanner" tab
2. Upload a small, safe text file
3. Click "Scan File"
4. Verify you get scan results from multiple engines

### 3. Test Hash Scanning
1. Click on the "Hash Scanner" tab
2. Enter a known safe hash (e.g., `d41d8cd98f00b204e9800998ecf8427e` - empty file MD5)
3. Click "Scan Hash"
4. Verify you get hash lookup results

## 🚨 Troubleshooting

### Common Issues

#### "Invalid API key" errors
- **Cause**: Incorrect API key or API not enabled
- **Solution**: Double-check your API keys and ensure all required APIs are enabled

#### "Rate limit exceeded" errors
- **Cause**: Too many requests in a short time
- **Solution**: Wait a few minutes and try again. The app has built-in rate limiting.

#### "Failed to scan" errors
- **Cause**: API service down or network issues
- **Solution**: Check your internet connection and try again later

#### API-specific errors
- **Google Safe Browsing**: Ensure you've enabled the Safe Browsing API in Google Cloud Console
- **OPSWAT MetaDefender**: Verify your account is active and has remaining credits
- **Hybrid Analysis**: Check your daily analysis limit
- **VirusTotal**: Verify your API key is active and not rate-limited

### Getting Help

If you encounter issues:
1. Check the developer console for specific error messages
2. Verify your API keys are correct and active
3. Ensure you have internet connectivity
4. Check the API provider's status pages for service outages

## 📊 API Rate Limits & Quotas

| API | Free Tier Limits | Paid Plans |
|-----|------------------|------------|
| Google Safe Browsing | Unlimited requests | Not required |
| OPSWAT MetaDefender | 100 scans/month | Starting at $99/month |
| Hybrid Analysis | 5 analyses/day | Starting at $199/month |
| VirusTotal | 500 requests/day | Starting at $2,333/month |

## 💡 Pro Tips

1. **Start with Google Safe Browsing** - It's free and unlimited, perfect for URL scanning
2. **Use VirusTotal as backup** - Great for comprehensive threat intelligence
3. **Monitor your usage** - Keep track of your API quotas to avoid interruptions
4. **Test with safe files** - Always test with known safe files/URLs first
5. **Check API status** - Some services may have scheduled maintenance

---

**🎉 Congratulations!** Once you've set up all API keys, your cybersecurity scanning platform will be fully functional with real-time threat detection capabilities.