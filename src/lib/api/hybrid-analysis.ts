import axios from 'axios';
import { createHash } from 'crypto';
import { API_PROVIDERS, rateLimiter } from '../api-config';

export interface HybridAnalysisEnvironment {
  id: number;
  name: string;
  type: string;
  platform: string;
}

export interface HybridAnalysisSubmission {
  job_id: string;
  sha256: string;
  submission_id: string;
  environment_id: number;
  state: string;
  analysis_started_at: string;
  completed_at: string | null;
  report_id: string;
}

export interface HybridAnalysisReport {
  submitted_filename: string;
  file_size: number;
  file_type: string;
  md5: string;
  sha1: string;
  sha256: string;
  targets: Array<{
    filename: string;
    file_size: number;
    file_type: string;
    md5: string;
    sha1: string;
    sha256: string;
  }>;
  analysis_start_time: string;
  analysis_end_time: string;
  environment_id: number;
  environment_description: string;
  classification: string;
  score: number;
  verdict: string;
  threats: Array<{
    threat_type: string;
    threat_name: string;
    confidence_level: string;
  }>;
  domains: Array<{
    domain: string;
    ip_address: string;
    type: string;
  }>;
  ips: Array<{
    ip: string;
    country: string;
    type: string;
  }>;
  urls: Array<{
    url: string;
    ip_address: string;
    type: string;
  }>;
}

export interface HybridAnalysisUrlReport {
  url: string;
  analysis_start_time: string;
  analysis_end_time: string;
  environment_id: number;
  environment_description: string;
  classification: string;
  score: number;
  verdict: string;
  threats: Array<{
    threat_type: string;
    threat_name: string;
    confidence_level: string;
  }>;
  domains: Array<{
    domain: string;
    ip_address: string;
    type: string;
  }>;
  ips: Array<{
    ip: string;
    country: string;
    type: string;
  }>;
}

export interface HybridAnalysisScanResponse {
  isMalicious: boolean;
  score: number;
  verdict: string;
  threats: Array<{
    threat_type: string;
    threat_name: string;
    confidence_level: string;
  }>;
  jobId: string;
  reportId: string;
  details: HybridAnalysisReport | HybridAnalysisUrlReport;
  provider: string;
  analysisTime: number;
}

export class HybridAnalysisAPI {
  private provider = API_PROVIDERS.hybridAnalysis;

  async scanFile(fileBuffer: Buffer, fileName: string): Promise<HybridAnalysisScanResponse> {
    if (!this.provider.enabled) {
      throw new Error('Hybrid Analysis API is not configured');
    }

    if (!rateLimiter.canMakeRequest('hybridAnalysis')) {
      throw new Error('Rate limit exceeded for Hybrid Analysis API');
    }

    try {
      rateLimiter.recordRequest('hybridAnalysis');

      // Get available environments
      const environments = await this.getAvailableEnvironments();
      const environmentId = environments[0]?.id || 100; // Default to Windows 7 32-bit

      // Calculate file hash
      const fileHash = createHash('sha256').update(fileBuffer).digest('hex');

      // Check if file already exists
      const existingReport = await this.getExistingReport(fileHash);
      if (existingReport) {
        return this.formatScanResult(existingReport, 'file');
      }

      // Submit file for analysis
      const formData = new FormData();
      formData.append('file', new Blob([fileBuffer]), fileName);
      formData.append('environment_id', environmentId.toString());
      formData.append('submit_name', fileName);

      const submitResponse = await axios.post(
        `${this.provider.config.baseUrl}/submit/file`,
        formData,
        {
          headers: {
            'api-key': this.provider.config.apiKey,
            'User-Agent': 'Falcon Sandbox'
          },
          timeout: this.provider.config.timeout
        }
      );

      const submission: HybridAnalysisSubmission = submitResponse.data;

      // Wait for analysis to complete
      const report = await this.waitForAnalysisCompletion(submission.job_id);
      return this.formatScanResult(report, 'file');

    } catch (error) {
      console.error('Hybrid Analysis file scan error:', error);
      
      if (axios.isAxiosError(error)) {
        if (error.response?.status === 400) {
          throw new Error('Invalid file or request format');
        } else if (error.response?.status === 401) {
          throw new Error('Invalid API key');
        } else if (error.response?.status === 403) {
          throw new Error('API key not authorized for file submission');
        } else if (error.response?.status === 413) {
          throw new Error('File size exceeds limit');
        } else if (error.response?.status === 429) {
          throw new Error('API rate limit exceeded');
        }
      }
      
      throw new Error('Failed to scan file with Hybrid Analysis');
    }
  }

  async scanUrl(url: string): Promise<HybridAnalysisScanResponse> {
    if (!this.provider.enabled) {
      throw new Error('Hybrid Analysis API is not configured');
    }

    if (!rateLimiter.canMakeRequest('hybridAnalysis')) {
      throw new Error('Rate limit exceeded for Hybrid Analysis API');
    }

    try {
      rateLimiter.recordRequest('hybridAnalysis');

      // Get available environments
      const environments = await this.getAvailableEnvironments();
      const environmentId = environments[0]?.id || 100; // Default to Windows 7 32-bit

      // Submit URL for analysis
      const submitResponse = await axios.post(
        `${this.provider.config.baseUrl}/submit/url`,
        {
          url,
          environment_id: environmentId,
          submit_name: url
        },
        {
          headers: {
            'api-key': this.provider.config.apiKey,
            'Content-Type': 'application/json',
            'User-Agent': 'Falcon Sandbox'
          },
          timeout: this.provider.config.timeout
        }
      );

      const submission: HybridAnalysisSubmission = submitResponse.data;

      // Wait for analysis to complete
      const report = await this.waitForUrlAnalysisCompletion(submission.job_id);
      return this.formatScanResult(report, 'url');

    } catch (error) {
      console.error('Hybrid Analysis URL scan error:', error);
      
      if (axios.isAxiosError(error)) {
        if (error.response?.status === 400) {
          throw new Error('Invalid URL format');
        } else if (error.response?.status === 401) {
          throw new Error('Invalid API key');
        } else if (error.response?.status === 429) {
          throw new Error('API rate limit exceeded');
        }
      }
      
      throw new Error('Failed to scan URL with Hybrid Analysis');
    }
  }

  private async getAvailableEnvironments(): Promise<HybridAnalysisEnvironment[]> {
    try {
      const response = await axios.get(
        `${this.provider.config.baseUrl}/environments`,
        {
          headers: {
            'api-key': this.provider.config.apiKey,
            'User-Agent': 'Falcon Sandbox'
          },
          timeout: this.provider.config.timeout
        }
      );

      return response.data;
    } catch (error) {
      console.error('Failed to get Hybrid Analysis environments:', error);
      return [];
    }
  }

  private async getExistingReport(sha256: string): Promise<HybridAnalysisReport | null> {
    try {
      const response = await axios.get(
        `${this.provider.config.baseUrl}/search/hash`,
        {
          headers: {
            'api-key': this.provider.config.apiKey,
            'User-Agent': 'Falcon Sandbox'
          },
          params: { hash: sha256 },
          timeout: this.provider.config.timeout
        }
      );

      const reports = response.data;
      if (reports.length > 0) {
        // Get the most recent report
        const latestReport = reports[0];
        const reportResponse = await axios.get(
          `${this.provider.config.baseUrl}/report/${latestReport.job_id}/summary`,
          {
            headers: {
              'api-key': this.provider.config.apiKey,
              'User-Agent': 'Falcon Sandbox'
            },
            timeout: this.provider.config.timeout
          }
        );

        return reportResponse.data;
      }

      return null;
    } catch (error) {
      // If no existing report found, continue with submission
      return null;
    }
  }

  private async waitForAnalysisCompletion(jobId: string): Promise<HybridAnalysisReport> {
    const maxAttempts = 60; // 10 minutes max wait time
    const pollInterval = 10000; // 10 seconds

    for (let attempt = 0; attempt < maxAttempts; attempt++) {
      try {
        const response = await axios.get(
          `${this.provider.config.baseUrl}/report/${jobId}/summary`,
          {
            headers: {
              'api-key': this.provider.config.apiKey,
              'User-Agent': 'Falcon Sandbox'
            },
            timeout: this.provider.config.timeout
          }
        );

        const report: HybridAnalysisReport = response.data;

        if (report.analysis_end_time) {
          return report;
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

    throw new Error('Analysis completion timeout');
  }

  private async waitForUrlAnalysisCompletion(jobId: string): Promise<HybridAnalysisUrlReport> {
    const maxAttempts = 36; // 6 minutes max wait time
    const pollInterval = 10000; // 10 seconds

    for (let attempt = 0; attempt < maxAttempts; attempt++) {
      try {
        const response = await axios.get(
          `${this.provider.config.baseUrl}/report/${jobId}/summary`,
          {
            headers: {
              'api-key': this.provider.config.apiKey,
              'User-Agent': 'Falcon Sandbox'
            },
            timeout: this.provider.config.timeout
          }
        );

        const report: HybridAnalysisUrlReport = response.data;

        if (report.analysis_end_time) {
          return report;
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

    throw new Error('URL analysis completion timeout');
  }

  private formatScanResult(
    result: HybridAnalysisReport | HybridAnalysisUrlReport,
    scanType: 'file' | 'url'
  ): HybridAnalysisScanResponse {
    const isMalicious = result.verdict === 'malicious' || result.score > 70;
    const analysisTime = result.analysis_end_time && result.analysis_start_time 
      ? new Date(result.analysis_end_time).getTime() - new Date(result.analysis_start_time).getTime()
      : 0;

    return {
      isMalicious,
      score: result.score,
      verdict: result.verdict,
      threats: result.threats || [],
      jobId: '',
      reportId: '',
      details: result,
      provider: 'Hybrid Analysis',
      analysisTime
    };
  }

  isConfigured(): boolean {
    return this.provider.enabled;
  }

  getRateLimitStatus(): { canMakeRequest: boolean; requestsRemaining: { minute: number; day: number } } {
    return {
      canMakeRequest: rateLimiter.canMakeRequest('hybridAnalysis'),
      requestsRemaining: {
        minute: Math.max(0, this.provider.config.rateLimit.requestsPerMinute - 0),
        day: Math.max(0, this.provider.config.rateLimit.requestsPerDay - 0)
      }
    };
  }
}

export const hybridAnalysisAPI = new HybridAnalysisAPI();