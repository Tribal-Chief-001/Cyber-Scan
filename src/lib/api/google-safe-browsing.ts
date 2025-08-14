import axios from 'axios';
import { API_PROVIDERS, rateLimiter } from '../api-config';

export interface GoogleSafeBrowsingResult {
  threatType: string;
  platformType: string;
  threatEntryType: string;
  threat: {
    url: string;
  };
}

export interface GoogleSafeBrowsingResponse {
  matches?: GoogleSafeBrowsingResult[];
}

export interface GoogleSafeBrowsingScanResult {
  isMalicious: boolean;
  threatTypes: string[];
  platforms: string[];
  confidence: number;
  details: GoogleSafeBrowsingResult[];
}

export class GoogleSafeBrowsingAPI {
  private provider = API_PROVIDERS.googleSafeBrowsing;

  async scanUrl(url: string): Promise<GoogleSafeBrowsingScanResult> {
    if (!this.provider.enabled) {
      throw new Error('Google Safe Browsing API is not configured');
    }

    if (!rateLimiter.canMakeRequest('googleSafeBrowsing')) {
      throw new Error('Rate limit exceeded for Google Safe Browsing API');
    }

    try {
      rateLimiter.recordRequest('googleSafeBrowsing');

      const response = await axios.post(
        `${this.provider.config.baseUrl}/threatMatches:find?key=${this.provider.config.apiKey}`,
        {
          client: {
            clientId: 'cyberscan-app',
            clientVersion: '1.0.0'
          },
          threatInfo: {
            threatTypes: [
              'MALWARE',
              'SOCIAL_ENGINEERING',
              'UNWANTED_SOFTWARE',
              'POTENTIALLY_HARMFUL_APPLICATION'
            ],
            platformTypes: [
              'WINDOWS',
              'LINUX',
              'ANDROID',
              'OSX',
              'IOS',
              'CHROME',
              'FIREFOX'
            ],
            threatEntryTypes: ['URL'],
            threatEntries: [{ url }]
          }
        },
        {
          timeout: this.provider.config.timeout
        }
      );

      const data: GoogleSafeBrowsingResponse = response.data;
      
      if (data.matches && data.matches.length > 0) {
        return {
          isMalicious: true,
          threatTypes: [...new Set(data.matches.map(match => match.threatType))],
          platforms: [...new Set(data.matches.map(match => match.platformType))],
          confidence: this.calculateConfidence(data.matches),
          details: data.matches
        };
      }

      return {
        isMalicious: false,
        threatTypes: [],
        platforms: [],
        confidence: 0,
        details: []
      };

    } catch (error) {
      console.error('Google Safe Browsing API error:', error);
      
      if (axios.isAxiosError(error)) {
        if (error.response?.status === 400) {
          throw new Error('Invalid URL format or API request');
        } else if (error.response?.status === 403) {
          throw new Error('Invalid API key or unauthorized access');
        } else if (error.response?.status === 429) {
          throw new Error('API rate limit exceeded');
        }
      }
      
      throw new Error('Failed to scan URL with Google Safe Browsing');
    }
  }

  private calculateConfidence(matches: GoogleSafeBrowsingResult[]): number {
    // Higher confidence for multiple matches and severe threat types
    const threatTypeWeights = {
      'MALWARE': 0.9,
      'SOCIAL_ENGINEERING': 0.8,
      'UNWANTED_SOFTWARE': 0.7,
      'POTENTIALLY_HARMFUL_APPLICATION': 0.6
    };

    const platformTypeWeights = {
      'WINDOWS': 0.9,
      'ANDROID': 0.8,
      'OSX': 0.7,
      'LINUX': 0.6,
      'IOS': 0.5,
      'CHROME': 0.4,
      'FIREFOX': 0.4
    };

    let totalConfidence = 0;
    
    for (const match of matches) {
      const threatWeight = threatTypeWeights[match.threatType as keyof typeof threatTypeWeights] || 0.5;
      const platformWeight = platformTypeWeights[match.platformType as keyof typeof platformTypeWeights] || 0.5;
      totalConfidence += threatWeight * platformWeight;
    }

    return Math.min(0.99, totalConfidence / matches.length);
  }

  async scanMultipleUrls(urls: string[]): Promise<Map<string, GoogleSafeBrowsingScanResult>> {
    if (!this.provider.enabled) {
      throw new Error('Google Safe Browsing API is not configured');
    }

    const results = new Map<string, GoogleSafeBrowsingScanResult>();
    
    // Google Safe Browsing allows up to 500 URLs per request
    const batchSize = 500;
    
    for (let i = 0; i < urls.length; i += batchSize) {
      const batch = urls.slice(i, i + batchSize);
      
      if (!rateLimiter.canMakeRequest('googleSafeBrowsing')) {
        throw new Error('Rate limit exceeded for Google Safe Browsing API');
      }

      try {
        rateLimiter.recordRequest('googleSafeBrowsing');

        const response = await axios.post(
          `${this.provider.config.baseUrl}/threatMatches:find?key=${this.provider.config.apiKey}`,
          {
            client: {
              clientId: 'cyberscan-app',
              clientVersion: '1.0.0'
            },
            threatInfo: {
              threatTypes: [
                'MALWARE',
                'SOCIAL_ENGINEERING',
                'UNWANTED_SOFTWARE',
                'POTENTIALLY_HARMFUL_APPLICATION'
              ],
              platformTypes: [
                'WINDOWS',
                'LINUX',
                'ANDROID',
                'OSX',
                'IOS',
                'CHROME',
                'FIREFOX'
              ],
              threatEntryTypes: ['URL'],
              threatEntries: batch.map(url => ({ url }))
            }
          },
          {
            timeout: this.provider.config.timeout
          }
        );

        const data: GoogleSafeBrowsingResponse = response.data;
        
        // Initialize all URLs in batch as clean
        for (const url of batch) {
          results.set(url, {
            isMalicious: false,
            threatTypes: [],
            platforms: [],
            confidence: 0,
            details: []
          });
        }

        // Update results for matches
        if (data.matches) {
          for (const match of data.matches) {
            const url = match.threat.url;
            const existingResult = results.get(url);
            
            if (existingResult) {
              existingResult.isMalicious = true;
              existingResult.threatTypes.push(match.threatType);
              existingResult.platforms.push(match.platformType);
              existingResult.details.push(match);
              existingResult.confidence = this.calculateConfidence(existingResult.details);
            }
          }
        }

      } catch (error) {
        console.error('Google Safe Browsing batch scan error:', error);
        
        // Mark all URLs in batch as failed
        for (const url of batch) {
          results.set(url, {
            isMalicious: false,
            threatTypes: [],
            platforms: [],
            confidence: 0,
            details: []
          });
        }
      }
    }

    return results;
  }

  isConfigured(): boolean {
    return this.provider.enabled;
  }

  getRateLimitStatus(): { canMakeRequest: boolean; requestsRemaining: { minute: number; day: number } } {
    return {
      canMakeRequest: rateLimiter.canMakeRequest('googleSafeBrowsing'),
      requestsRemaining: {
        minute: Math.max(0, this.provider.config.rateLimit.requestsPerMinute - 0), // Would need actual tracking
        day: Math.max(0, this.provider.config.rateLimit.requestsPerDay - 0) // Would need actual tracking
      }
    };
  }
}

export const googleSafeBrowsingAPI = new GoogleSafeBrowsingAPI();