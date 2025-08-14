import axios from 'axios';
import { createHash } from 'crypto';
import { API_PROVIDERS, rateLimiter } from '../api-config';

export interface MetaDefenderScanResult {
  scan_id: string;
  data_id: string;
  progress_percentage: number;
  scan_all_result_a: string;
  scan_all_result_i: number;
  scan_details: {
    engine_1: {
      engine: string;
      result: string;
      threat_found: string;
      scan_time: number;
      def_time: string;
    };
    [key: string]: any;
  };
  file_info: {
    file_type: string;
    file_size: number;
    md5: string;
    sha1: string;
    sha256: string;
    display_name: string;
  };
  process_info: {
    post_processing: Record<string, unknown>;
    extracted_files: number;
  };
}

export interface MetaDefenderHashResult {
  data_id: string;
  file_info: {
    file_type: string;
    file_size: number;
    md5: string;
    sha1: string;
    sha256: string;
    display_name: string;
  };
  scan_results: {
    scan_details: {
      [key: string]: {
        engine: string;
        result: string;
        threat_found: string;
        scan_time: number;
        def_time: string;
      };
    };
    scan_all_result_a: string;
    scan_all_result_i: number;
    total_avs: number;
    total_detected_avs: number;
  };
}

export interface MetaDefenderUrlResult {
  data_id: string;
  scan_results: {
    scan_details: {
      [key: string]: {
        engine: string;
        result: string;
        threat_found: string;
        scan_time: number;
        def_time: string;
      };
    };
    scan_all_result_a: string;
    scan_all_result_i: number;
    total_avs: number;
    total_detected_avs: number;
  };
}

export interface MetaDefenderScanResponse {
  isMalicious: boolean;
  detectionRate: number;
  totalEngines: number;
  threatsFound: string[];
  scanId: string;
  details: MetaDefenderScanResult | MetaDefenderHashResult | MetaDefenderUrlResult;
  provider: string;
}

export class OPSWATMetaDefenderAPI {
  private provider = API_PROVIDERS.opswatMetaDefender;

  async scanFile(fileBuffer: Buffer, fileName: string): Promise<MetaDefenderScanResponse> {
    if (!this.provider.enabled) {
      throw new Error('OPSWAT MetaDefender API is not configured');
    }

    if (!rateLimiter.canMakeRequest('opswatMetaDefender')) {
      throw new Error('Rate limit exceeded for OPSWAT MetaDefender API');
    }

    try {
      rateLimiter.recordRequest('opswatMetaDefender');

      // Upload file for scanning
      const uploadResponse = await axios.post(
        `${this.provider.config.baseUrl}/file`,
        fileBuffer,
        {
          headers: {
            'Content-Type': 'application/octet-stream',
            'apikey': this.provider.config.apiKey,
            'filename': fileName
          },
          timeout: this.provider.config.timeout
        }
      );

      const { data_id } = uploadResponse.data;

      // Wait for scan to complete
      const scanResult = await this.waitForScanCompletion(data_id);

      return this.formatScanResult(scanResult, 'file');

    } catch (error) {
      console.error('OPSWAT MetaDefender file scan error:', error);
      
      if (axios.isAxiosError(error)) {
        if (error.response?.status === 400) {
          throw new Error('Invalid file or request format');
        } else if (error.response?.status === 401) {
          throw new Error('Invalid API key');
        } else if (error.response?.status === 403) {
          throw new Error('API key not authorized for file scanning');
        } else if (error.response?.status === 413) {
          throw new Error('File size exceeds limit');
        } else if (error.response?.status === 429) {
          throw new Error('API rate limit exceeded');
        }
      }
      
      throw new Error('Failed to scan file with OPSWAT MetaDefender');
    }
  }

  async scanHash(hash: string, hashType: 'md5' | 'sha1' | 'sha256' = 'sha256'): Promise<MetaDefenderScanResponse> {
    if (!this.provider.enabled) {
      throw new Error('OPSWAT MetaDefender API is not configured');
    }

    if (!rateLimiter.canMakeRequest('opswatMetaDefender')) {
      throw new Error('Rate limit exceeded for OPSWAT MetaDefender API');
    }

    try {
      rateLimiter.recordRequest('opswatMetaDefender');

      const response = await axios.get(
        `${this.provider.config.baseUrl}/hash/${hash}`,
        {
          headers: {
            'apikey': this.provider.config.apiKey
          },
          timeout: this.provider.config.timeout
        }
      );

      const scanResult: MetaDefenderHashResult = response.data;
      return this.formatScanResult(scanResult, 'hash');

    } catch (error) {
      console.error('OPSWAT MetaDefender hash scan error:', error);
      
      if (axios.isAxiosError(error)) {
        if (error.response?.status === 404) {
          throw new Error('Hash not found in database');
        } else if (error.response?.status === 401) {
          throw new Error('Invalid API key');
        } else if (error.response?.status === 429) {
          throw new Error('API rate limit exceeded');
        }
      }
      
      throw new Error('Failed to scan hash with OPSWAT MetaDefender');
    }
  }

  async scanUrl(url: string): Promise<MetaDefenderScanResponse> {
    if (!this.provider.enabled) {
      throw new Error('OPSWAT MetaDefender API is not configured');
    }

    if (!rateLimiter.canMakeRequest('opswatMetaDefender')) {
      throw new Error('Rate limit exceeded for OPSWAT MetaDefender API');
    }

    try {
      rateLimiter.recordRequest('opswatMetaDefender');

      // Submit URL for scanning
      const submitResponse = await axios.post(
        `${this.provider.config.baseUrl}/url`,
        { url },
        {
          headers: {
            'apikey': this.provider.config.apiKey,
            'Content-Type': 'application/json'
          },
          timeout: this.provider.config.timeout
        }
      );

      const { data_id } = submitResponse.data;

      // Wait for scan to complete
      const scanResult = await this.waitForUrlScanCompletion(data_id);
      return this.formatScanResult(scanResult, 'url');

    } catch (error) {
      console.error('OPSWAT MetaDefender URL scan error:', error);
      
      if (axios.isAxiosError(error)) {
        if (error.response?.status === 400) {
          throw new Error('Invalid URL format');
        } else if (error.response?.status === 401) {
          throw new Error('Invalid API key');
        } else if (error.response?.status === 429) {
          throw new Error('API rate limit exceeded');
        }
      }
      
      throw new Error('Failed to scan URL with OPSWAT MetaDefender');
    }
  }

  private async waitForScanCompletion(dataId: string): Promise<MetaDefenderScanResult> {
    const maxAttempts = 30; // 5 minutes max wait time
    const pollInterval = 10000; // 10 seconds

    for (let attempt = 0; attempt < maxAttempts; attempt++) {
      try {
        const response = await axios.get(
          `${this.provider.config.baseUrl}/file/${dataId}`,
          {
            headers: {
              'apikey': this.provider.config.apiKey
            },
            timeout: this.provider.config.timeout
          }
        );

        const scanResult: MetaDefenderScanResult = response.data;

        if (scanResult.progress_percentage === 100) {
          return scanResult;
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

    throw new Error('Scan completion timeout');
  }

  private async waitForUrlScanCompletion(dataId: string): Promise<MetaDefenderUrlResult> {
    const maxAttempts = 20; // ~3 minutes max wait time
    const pollInterval = 10000; // 10 seconds

    for (let attempt = 0; attempt < maxAttempts; attempt++) {
      try {
        const response = await axios.get(
          `${this.provider.config.baseUrl}/url/${dataId}`,
          {
            headers: {
              'apikey': this.provider.config.apiKey
            },
            timeout: this.provider.config.timeout
          }
        );

        const scanResult: MetaDefenderUrlResult = response.data;

        if (scanResult.scan_results) {
          return scanResult;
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

  private formatScanResult(
    result: MetaDefenderScanResult | MetaDefenderHashResult | MetaDefenderUrlResult,
    scanType: 'file' | 'hash' | 'url'
  ): MetaDefenderScanResponse {
    let scanDetails: any;
    let scanAllResult: string;
    let scanAllResultI: number;

    if ('scan_details' in result) {
      // File scan result
      const fileResult = result as MetaDefenderScanResult;
      scanDetails = fileResult;
      scanAllResult = fileResult.scan_all_result_a;
      scanAllResultI = fileResult.scan_all_result_i;
    } else if ('scan_results' in result) {
      // Hash or URL scan result
      const hashOrUrlResult = result as MetaDefenderHashResult | MetaDefenderUrlResult;
      scanDetails = hashOrUrlResult;
      scanAllResult = hashOrUrlResult.scan_results.scan_all_result_a;
      scanAllResultI = hashOrUrlResult.scan_results.scan_all_result_i;
    } else {
      throw new Error('Invalid scan result format');
    }

    const isMalicious = scanAllResultI > 0;
    const totalEngines = scanDetails.scan_results?.total_avs || Object.keys(scanDetails.scan_details || {}).length;
    const detectedEngines = scanDetails.scan_results?.total_detected_avs || scanAllResultI;
    const detectionRate = totalEngines > 0 ? (detectedEngines / totalEngines) * 100 : 0;

    const threatsFound: string[] = [];
    if (scanDetails.scan_details) {
      Object.values(scanDetails.scan_details).forEach((engine: any) => {
        if (engine.threat_found && engine.threat_found !== 'No threat detected') {
          threatsFound.push(engine.threat_found);
        }
      });
    }

    return {
      isMalicious,
      detectionRate,
      totalEngines,
      threatsFound: [...new Set(threatsFound)],
      scanId: scanDetails.data_id || scanDetails.scan_id || '',
      details: scanDetails,
      provider: 'OPSWAT MetaDefender'
    };
  }

  isConfigured(): boolean {
    return this.provider.enabled;
  }

  getRateLimitStatus(): { canMakeRequest: boolean; requestsRemaining: { minute: number; day: number } } {
    return {
      canMakeRequest: rateLimiter.canMakeRequest('opswatMetaDefender'),
      requestsRemaining: {
        minute: Math.max(0, this.provider.config.rateLimit.requestsPerMinute - 0),
        day: Math.max(0, this.provider.config.rateLimit.requestsPerDay - 0)
      }
    };
  }
}

export const opswatMetaDefenderAPI = new OPSWATMetaDefenderAPI();