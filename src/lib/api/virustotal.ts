import axios from 'axios';
import { createHash } from 'crypto';
import { API_PROVIDERS, rateLimiter } from '../api-config';

export interface VirusTotalEngine {
  engine: string;
  engine_version: string;
  engine_update: string;
  method: string;
  result: string;
  category: string;
}

export interface VirusTotalFileScan {
  scan_id: string;
  sha1: string;
  sha256: string;
  md5: string;
  scan_date: string;
  positives: number;
  total: number;
  scans: {
    [key: string]: VirusTotalEngine;
  };
  permalink: string;
  verbose_msg: string;
}

export interface VirusTotalUrlScan {
  scan_id: string;
  url: string;
  scan_date: string;
  positives: number;
  total: number;
  scans: {
    [key: string]: VirusTotalEngine;
  };
  permalink: string;
  verbose_msg: string;
}

export interface VirusTotalFileReport {
  scan_id: string;
  sha1: string;
  sha256: string;
  md5: string;
  scan_date: string;
  positives: number;
  total: number;
  scans: {
    [key: string]: VirusTotalEngine;
  };
  permalink: string;
  verbose_msg: string;
  detection_names: string[];
}

export interface VirusTotalUrlReport {
  scan_id: string;
  url: string;
  scan_date: string;
  positives: number;
  total: number;
  scans: {
    [key: string]: VirusTotalEngine;
  };
  permalink: string;
  verbose_msg: string;
  detection_names: string[];
}

export interface VirusTotalScanResponse {
  isMalicious: boolean;
  detectionRate: number;
  totalEngines: number;
  positives: number;
  threatsFound: string[];
  scanId: string;
  permalink: string;
  details: VirusTotalFileReport | VirusTotalUrlReport;
  provider: string;
}

export class VirusTotalAPI {
  private provider = API_PROVIDERS.virusTotal;

  async scanFile(fileBuffer: Buffer, fileName: string): Promise<VirusTotalScanResponse> {
    if (!this.provider.enabled) {
      throw new Error('VirusTotal API is not configured');
    }

    if (!rateLimiter.canMakeRequest('virusTotal')) {
      throw new Error('Rate limit exceeded for VirusTotal API');
    }

    try {
      rateLimiter.recordRequest('virusTotal');

      // Calculate file hashes
      const sha256 = createHash('sha256').update(fileBuffer).digest('hex');
      const md5 = createHash('md5').update(fileBuffer).digest('hex');

      // First check if file already exists
      const existingReport = await this.getFileReport(sha256);
      if (existingReport) {
        return this.formatScanResult(existingReport, 'file');
      }

      // Upload file for scanning
      const formData = new FormData();
      formData.append('file', new Blob([fileBuffer]), fileName);

      const uploadResponse = await axios.post(
        `${this.provider.config.baseUrl}/files`,
        formData,
        {
          headers: {
            'x-apikey': this.provider.config.apiKey
          },
          timeout: this.provider.config.timeout
        }
      );

      const scanData: VirusTotalFileScan = uploadResponse.data;

      // Wait for scan to complete
      const report = await this.waitForFileScanCompletion(scanData.scan_id);
      return this.formatScanResult(report, 'file');

    } catch (error) {
      console.error('VirusTotal file scan error:', error);
      
      if (axios.isAxiosError(error)) {
        if (error.response?.status === 400) {
          throw new Error('Invalid file or request format');
        } else if (error.response?.status === 401) {
          throw new Error('Invalid API key');
        } else if (error.response?.status === 403) {
          throw new Error('API key not authorized');
        } else if (error.response?.status === 413) {
          throw new Error('File size exceeds limit');
        } else if (error.response?.status === 429) {
          throw new Error('API rate limit exceeded');
        } else if (error.response?.status === 204) {
          throw new Error('API quota exceeded for the day');
        }
      }
      
      throw new Error('Failed to scan file with VirusTotal');
    }
  }

  async scanUrl(url: string): Promise<VirusTotalScanResponse> {
    if (!this.provider.enabled) {
      throw new Error('VirusTotal API is not configured');
    }

    if (!rateLimiter.canMakeRequest('virusTotal')) {
      throw new Error('Rate limit exceeded for VirusTotal API');
    }

    try {
      rateLimiter.recordRequest('virusTotal');

      // Submit URL for scanning
      const submitResponse = await axios.post(
        `${this.provider.config.baseUrl}/urls`,
        new URLSearchParams({ url }),
        {
          headers: {
            'x-apikey': this.provider.config.apiKey,
            'Content-Type': 'application/x-www-form-urlencoded'
          },
          timeout: this.provider.config.timeout
        }
      );

      const scanData: VirusTotalUrlScan = submitResponse.data;

      // Wait for scan to complete
      const report = await this.waitForUrlScanCompletion(scanData.scan_id);
      return this.formatScanResult(report, 'url');

    } catch (error) {
      console.error('VirusTotal URL scan error:', error);
      
      if (axios.isAxiosError(error)) {
        if (error.response?.status === 400) {
          throw new Error('Invalid URL format');
        } else if (error.response?.status === 401) {
          throw new Error('Invalid API key');
        } else if (error.response?.status === 429) {
          throw new Error('API rate limit exceeded');
        } else if (error.response?.status === 204) {
          throw new Error('API quota exceeded for the day');
        }
      }
      
      throw new Error('Failed to scan URL with VirusTotal');
    }
  }

  async scanHash(hash: string): Promise<VirusTotalScanResponse> {
    if (!this.provider.enabled) {
      throw new Error('VirusTotal API is not configured');
    }

    if (!rateLimiter.canMakeRequest('virusTotal')) {
      throw new Error('Rate limit exceeded for VirusTotal API');
    }

    try {
      rateLimiter.recordRequest('virusTotal');

      const report = await this.getFileReport(hash);
      if (!report) {
        throw new Error('Hash not found in VirusTotal database');
      }

      return this.formatScanResult(report, 'file');

    } catch (error) {
      console.error('VirusTotal hash scan error:', error);
      
      if (axios.isAxiosError(error)) {
        if (error.response?.status === 404) {
          throw new Error('Hash not found in VirusTotal database');
        } else if (error.response?.status === 401) {
          throw new Error('Invalid API key');
        } else if (error.response?.status === 429) {
          throw new Error('API rate limit exceeded');
        } else if (error.response?.status === 204) {
          throw new Error('API quota exceeded for the day');
        }
      }
      
      throw new Error('Failed to scan hash with VirusTotal');
    }
  }

  private async getFileReport(resource: string): Promise<VirusTotalFileReport | null> {
    try {
      const response = await axios.get(
        `${this.provider.config.baseUrl}/files/${resource}`,
        {
          headers: {
            'x-apikey': this.provider.config.apiKey
          },
          timeout: this.provider.config.timeout
        }
      );

      const report: VirusTotalFileReport = response.data;
      
      // Extract detection names
      const detectionNames: string[] = [];
      if (report.scans) {
        Object.values(report.scans).forEach((engine: VirusTotalEngine) => {
          if (engine.result && engine.result !== 'clean' && engine.result !== 'unrated') {
            detectionNames.push(engine.result);
          }
        });
      }
      report.detection_names = [...new Set(detectionNames)];

      return report;
    } catch (error) {
      if (axios.isAxiosError(error) && error.response?.status === 404) {
        return null;
      }
      throw error;
    }
  }

  private async waitForFileScanCompletion(scanId: string): Promise<VirusTotalFileReport> {
    const maxAttempts = 30; // 5 minutes max wait time
    const pollInterval = 10000; // 10 seconds

    for (let attempt = 0; attempt < maxAttempts; attempt++) {
      try {
        const response = await axios.get(
          `${this.provider.config.baseUrl}/analyses/${scanId}`,
          {
            headers: {
              'x-apikey': this.provider.config.apiKey
            },
            timeout: this.provider.config.timeout
          }
        );

        const analysis = response.data;
        
        if (analysis.status === 'completed') {
          // Get the file report
          const fileReport = await this.getFileReport(analysis.meta.file_info.sha256);
          if (fileReport) {
            return fileReport;
          }
        }

        await new Promise(resolve => setTimeout(resolve, pollInterval));
      } catch (error) {
        if (axios.isAxiosError(error) && error.response?.status === 404) {
          await new Promise(resolve => setTimeout(resolve, pollInterval));
          continue;
        }
        throw error;
      }
    }

    throw new Error('File scan completion timeout');
  }

  private async waitForUrlScanCompletion(scanId: string): Promise<VirusTotalUrlReport> {
    const maxAttempts = 30; // 5 minutes max wait time
    const pollInterval = 10000; // 10 seconds

    for (let attempt = 0; attempt < maxAttempts; attempt++) {
      try {
        const response = await axios.get(
          `${this.provider.config.baseUrl}/analyses/${scanId}`,
          {
            headers: {
              'x-apikey': this.provider.config.apiKey
            },
            timeout: this.provider.config.timeout
          }
        );

        const analysis = response.data;
        
        if (analysis.status === 'completed') {
          // Get the URL report
          const urlReport = await this.getUrlReport(analysis.meta.url_info.url);
          if (urlReport) {
            return urlReport;
          }
        }

        await new Promise(resolve => setTimeout(resolve, pollInterval));
      } catch (error) {
        if (axios.isAxiosError(error) && error.response?.status === 404) {
          await new Promise(resolve => setTimeout(resolve, pollInterval));
          continue;
        }
        throw error;
      }
    }

    throw new Error('URL scan completion timeout');
  }

  private async getUrlReport(url: string): Promise<VirusTotalUrlReport | null> {
    try {
      const response = await axios.get(
        `${this.provider.config.baseUrl}/urls/${encodeURIComponent(url)}`,
        {
          headers: {
            'x-apikey': this.provider.config.apiKey
          },
          timeout: this.provider.config.timeout
        }
      );

      const report: VirusTotalUrlReport = response.data;
      
      // Extract detection names
      const detectionNames: string[] = [];
      if (report.scans) {
        Object.values(report.scans).forEach((engine: VirusTotalEngine) => {
          if (engine.result && engine.result !== 'clean' && engine.result !== 'unrated') {
            detectionNames.push(engine.result);
          }
        });
      }
      report.detection_names = [...new Set(detectionNames)];

      return report;
    } catch (error) {
      if (axios.isAxiosError(error) && error.response?.status === 404) {
        return null;
      }
      throw error;
    }
  }

  private formatScanResult(
    result: VirusTotalFileReport | VirusTotalUrlReport,
    scanType: 'file' | 'url'
  ): VirusTotalScanResponse {
    const isMalicious = result.positives > 0;
    const detectionRate = result.total > 0 ? (result.positives / result.total) * 100 : 0;

    return {
      isMalicious,
      detectionRate,
      totalEngines: result.total,
      positives: result.positives,
      threatsFound: result.detection_names || [],
      scanId: result.scan_id,
      permalink: result.permalink,
      details: result,
      provider: 'VirusTotal'
    };
  }

  isConfigured(): boolean {
    return this.provider.enabled;
  }

  getRateLimitStatus(): { canMakeRequest: boolean; requestsRemaining: { minute: number; day: number } } {
    return {
      canMakeRequest: rateLimiter.canMakeRequest('virusTotal'),
      requestsRemaining: {
        minute: Math.max(0, this.provider.config.rateLimit.requestsPerMinute - 0),
        day: Math.max(0, this.provider.config.rateLimit.requestsPerDay - 0)
      }
    };
  }
}

export const virusTotalAPI = new VirusTotalAPI();