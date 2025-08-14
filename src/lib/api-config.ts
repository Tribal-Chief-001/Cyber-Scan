// API Configuration and Management
export interface ApiConfig {
  apiKey: string;
  baseUrl: string;
  timeout: number;
  rateLimit: {
    requestsPerMinute: number;
    requestsPerDay: number;
  };
}

export interface ApiProvider {
  name: string;
  config: ApiConfig;
  enabled: boolean;
  capabilities: {
    fileScanning: boolean;
    urlScanning: boolean;
    hashScanning: boolean;
  };
}

// API Providers Configuration
export const API_PROVIDERS: Record<string, ApiProvider> = {
  googleSafeBrowsing: {
    name: 'Google Safe Browsing',
    config: {
      apiKey: process.env.GOOGLE_SAFE_BROWSING_API_KEY || '',
      baseUrl: 'https://safebrowsing.googleapis.com/v4',
      timeout: parseInt(process.env.API_TIMEOUT || '30000'),
      rateLimit: {
        requestsPerMinute: 60,
        requestsPerDay: Infinity // Unlimited
      }
    },
    enabled: !!process.env.GOOGLE_SAFE_BROWSING_API_KEY,
    capabilities: {
      fileScanning: false,
      urlScanning: true,
      hashScanning: false
    }
  },
  
  opswatMetaDefender: {
    name: 'OPSWAT MetaDefender',
    config: {
      apiKey: process.env.OPSWAT_METADEFENDER_API_KEY || '',
      baseUrl: 'https://api.metadefender.com/v4',
      timeout: parseInt(process.env.API_TIMEOUT || '30000'),
      rateLimit: {
        requestsPerMinute: 10,
        requestsPerDay: 100 // Free tier limit
      }
    },
    enabled: !!process.env.OPSWAT_METADEFENDER_API_KEY,
    capabilities: {
      fileScanning: true,
      urlScanning: true,
      hashScanning: true
    }
  },
  
  hybridAnalysis: {
    name: 'Hybrid Analysis',
    config: {
      apiKey: process.env.HYBRID_ANALYSIS_API_KEY || '',
      baseUrl: 'https://www.hybrid-analysis.com/api/v2',
      timeout: parseInt(process.env.API_TIMEOUT || '30000'),
      rateLimit: {
        requestsPerMinute: 4,
        requestsPerDay: 50 // Free tier limit
      }
    },
    enabled: !!process.env.HYBRID_ANALYSIS_API_KEY,
    capabilities: {
      fileScanning: true,
      urlScanning: true,
      hashScanning: false
    }
  },
  
  virusTotal: {
    name: 'VirusTotal',
    config: {
      apiKey: process.env.VIRUSTOTAL_API_KEY || '',
      baseUrl: 'https://www.virustotal.com/vtapi/v3',
      timeout: parseInt(process.env.API_TIMEOUT || '30000'),
      rateLimit: {
        requestsPerMinute: 4,
        requestsPerDay: 500 // Public API limit
      }
    },
    enabled: !!process.env.VIRUSTOTAL_API_KEY,
    capabilities: {
      fileScanning: true,
      urlScanning: true,
      hashScanning: true
    }
  }
};

// Rate limiting utilities
export class RateLimiter {
  private requests: Map<string, number[]> = new Map();
  
  canMakeRequest(providerName: string): boolean {
    const provider = API_PROVIDERS[providerName];
    if (!provider) return false;
    
    const now = Date.now();
    const oneMinuteAgo = now - 60 * 1000;
    const oneDayAgo = now - 24 * 60 * 60 * 1000;
    
    const requests = this.requests.get(providerName) || [];
    
    // Clean old requests
    const recentRequests = requests.filter(time => time > oneDayAgo);
    this.requests.set(providerName, recentRequests);
    
    // Check rate limits
    const minuteRequests = recentRequests.filter(time => time > oneMinuteAgo).length;
    const dayRequests = recentRequests.length;
    
    return (
      minuteRequests < provider.config.rateLimit.requestsPerMinute &&
      dayRequests < provider.config.rateLimit.requestsPerDay
    );
  }
  
  recordRequest(providerName: string): void {
    const requests = this.requests.get(providerName) || [];
    requests.push(Date.now());
    this.requests.set(providerName, requests);
  }
}

export const rateLimiter = new RateLimiter();

// Helper functions
export function getEnabledProviders(): ApiProvider[] {
  return Object.values(API_PROVIDERS).filter(provider => provider.enabled);
}

export function getProvidersForCapability(capability: keyof ApiProvider['capabilities']): ApiProvider[] {
  return Object.values(API_PROVIDERS).filter(provider => 
    provider.enabled && provider.capabilities[capability]
  );
}

export function isAnyProviderEnabled(): boolean {
  return Object.values(API_PROVIDERS).some(provider => provider.enabled);
}