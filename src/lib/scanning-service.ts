import { googleSafeBrowsingAPI, GoogleSafeBrowsingScanResult } from './api/google-safe-browsing';
import { opswatMetaDefenderAPI, MetaDefenderScanResponse } from './api/opswat-metadefender';
import { hybridAnalysisAPI, HybridAnalysisScanResponse } from './api/hybrid-analysis';
import { virusTotalAPI, VirusTotalScanResponse } from './api/virustotal';
import { getProvidersForCapability, isAnyProviderEnabled } from './api-config';

export interface UnifiedScanResult {
  overallStatus: 'CLEAN' | 'SUSPICIOUS' | 'MALICIOUS' | 'THREAT_DETECTED';
  confidence: number;
  providers: {
    googleSafeBrowsing?: GoogleSafeBrowsingScanResult;
    opswatMetaDefender?: MetaDefenderScanResponse;
    hybridAnalysis?: HybridAnalysisScanResponse;
    virusTotal?: VirusTotalScanResponse;
  };
  threatsFound: string[];
  detectionRate: number;
  totalEngines: number;
  scanTime: number;
  errors: string[];
}

export class ScanningService {
  async scanFile(fileBuffer: Buffer, fileName: string): Promise<UnifiedScanResult> {
    if (!isAnyProviderEnabled()) {
      throw new Error('No scanning providers are configured');
    }

    const startTime = Date.now();
    const results: UnifiedScanResult['providers'] = {};
    const errors: string[] = [];
    const threatsFound: string[] = [];
    let totalEngines = 0;
    let weightedDetections = 0;

    const fileProviders = getProvidersForCapability('fileScanning');

    // Try OPSWAT MetaDefender first (primary for files)
    if (fileProviders.some(p => p.name === 'OPSWAT MetaDefender')) {
      try {
        const result = await opswatMetaDefenderAPI.scanFile(fileBuffer, fileName);
        results.opswatMetaDefender = result;
        totalEngines += result.totalEngines;
        weightedDetections += (result.detectionRate / 100) * result.totalEngines * 1.2; // Weight MetaDefender higher
        if (result.threatsFound.length > 0) {
          threatsFound.push(...result.threatsFound);
        }
      } catch (error) {
        errors.push(`OPSWAT MetaDefender: ${error instanceof Error ? error.message : 'Unknown error'}`);
      }
    }

    // Try Hybrid Analysis for behavioral analysis
    if (fileProviders.some(p => p.name === 'Hybrid Analysis')) {
      try {
        const result = await hybridAnalysisAPI.scanFile(fileBuffer, fileName);
        results.hybridAnalysis = result;
        if (result.isMalicious) {
          weightedDetections += 1.5; // High weight for behavioral detection
          threatsFound.push(...result.threats.map(t => `${t.threat_type}: ${t.threat_name}`));
        }
      } catch (error) {
        errors.push(`Hybrid Analysis: ${error instanceof Error ? error.message : 'Unknown error'}`);
      }
    }

    // Try VirusTotal as backup
    if (fileProviders.some(p => p.name === 'VirusTotal') && !results.opswatMetaDefender) {
      try {
        const result = await virusTotalAPI.scanFile(fileBuffer, fileName);
        results.virusTotal = result;
        totalEngines += result.totalEngines;
        weightedDetections += (result.detectionRate / 100) * result.totalEngines;
        if (result.threatsFound.length > 0) {
          threatsFound.push(...result.threatsFound);
        }
      } catch (error) {
        errors.push(`VirusTotal: ${error instanceof Error ? error.message : 'Unknown error'}`);
      }
    }

    const scanTime = Date.now() - startTime;
    const detectionRate = totalEngines > 0 ? (weightedDetections / totalEngines) * 100 : 0;

    return this.formatUnifiedResult({
      results,
      threatsFound: [...new Set(threatsFound)],
      detectionRate,
      totalEngines,
      scanTime,
      errors
    });
  }

  async scanUrl(url: string): Promise<UnifiedScanResult> {
    if (!isAnyProviderEnabled()) {
      throw new Error('No scanning providers are configured');
    }

    const startTime = Date.now();
    const results: UnifiedScanResult['providers'] = {};
    const errors: string[] = [];
    const threatsFound: string[] = [];
    let totalEngines = 0;
    let weightedDetections = 0;

    const urlProviders = getProvidersForCapability('urlScanning');

    // Try Google Safe Browsing first (unlimited, free)
    if (urlProviders.some(p => p.name === 'Google Safe Browsing')) {
      try {
        const result = await googleSafeBrowsingAPI.scanUrl(url);
        results.googleSafeBrowsing = result;
        if (result.isMalicious) {
          weightedDetections += result.confidence * 100;
          threatsFound.push(...result.threatTypes);
        }
      } catch (error) {
        errors.push(`Google Safe Browsing: ${error instanceof Error ? error.message : 'Unknown error'}`);
      }
    }

    // Try OPSWAT MetaDefender for additional URL scanning
    if (urlProviders.some(p => p.name === 'OPSWAT MetaDefender')) {
      try {
        const result = await opswatMetaDefenderAPI.scanUrl(url);
        results.opswatMetaDefender = result;
        totalEngines += result.totalEngines;
        weightedDetections += (result.detectionRate / 100) * result.totalEngines;
        if (result.threatsFound.length > 0) {
          threatsFound.push(...result.threatsFound);
        }
      } catch (error) {
        errors.push(`OPSWAT MetaDefender: ${error instanceof Error ? error.message : 'Unknown error'}`);
      }
    }

    // Try Hybrid Analysis for behavioral URL analysis
    if (urlProviders.some(p => p.name === 'Hybrid Analysis')) {
      try {
        const result = await hybridAnalysisAPI.scanUrl(url);
        results.hybridAnalysis = result;
        if (result.isMalicious) {
          weightedDetections += (result.score / 100) * 50; // Scale score 0-100 to 0-50
          threatsFound.push(...result.threats.map(t => `${t.threat_type}: ${t.threat_name}`));
        }
      } catch (error) {
        errors.push(`Hybrid Analysis: ${error instanceof Error ? error.message : 'Unknown error'}`);
      }
    }

    // Try VirusTotal as backup
    if (urlProviders.some(p => p.name === 'VirusTotal') && !results.googleSafeBrowsing) {
      try {
        const result = await virusTotalAPI.scanUrl(url);
        results.virusTotal = result;
        totalEngines += result.totalEngines;
        weightedDetections += (result.detectionRate / 100) * result.totalEngines;
        if (result.threatsFound.length > 0) {
          threatsFound.push(...result.threatsFound);
        }
      } catch (error) {
        errors.push(`VirusTotal: ${error instanceof Error ? error.message : 'Unknown error'}`);
      }
    }

    const scanTime = Date.now() - startTime;
    const detectionRate = totalEngines > 0 ? (weightedDetections / totalEngines) * 100 : 0;

    return this.formatUnifiedResult({
      results,
      threatsFound: [...new Set(threatsFound)],
      detectionRate,
      totalEngines,
      scanTime,
      errors
    });
  }

  async scanHash(hash: string, hashType: 'md5' | 'sha1' | 'sha256' = 'sha256'): Promise<UnifiedScanResult> {
    if (!isAnyProviderEnabled()) {
      throw new Error('No scanning providers are configured');
    }

    const startTime = Date.now();
    const results: UnifiedScanResult['providers'] = {};
    const errors: string[] = [];
    const threatsFound: string[] = [];
    let totalEngines = 0;
    let weightedDetections = 0;

    const hashProviders = getProvidersForCapability('hashScanning');

    // Try OPSWAT MetaDefender first (primary for hashes)
    if (hashProviders.some(p => p.name === 'OPSWAT MetaDefender')) {
      try {
        const result = await opswatMetaDefenderAPI.scanHash(hash, hashType);
        results.opswatMetaDefender = result;
        totalEngines += result.totalEngines;
        weightedDetections += (result.detectionRate / 100) * result.totalEngines * 1.2;
        if (result.threatsFound.length > 0) {
          threatsFound.push(...result.threatsFound);
        }
      } catch (error) {
        errors.push(`OPSWAT MetaDefender: ${error instanceof Error ? error.message : 'Unknown error'}`);
      }
    }

    // Try VirusTotal as backup
    if (hashProviders.some(p => p.name === 'VirusTotal') && !results.opswatMetaDefender) {
      try {
        const result = await virusTotalAPI.scanHash(hash);
        results.virusTotal = result;
        totalEngines += result.totalEngines;
        weightedDetections += (result.detectionRate / 100) * result.totalEngines;
        if (result.threatsFound.length > 0) {
          threatsFound.push(...result.threatsFound);
        }
      } catch (error) {
        errors.push(`VirusTotal: ${error instanceof Error ? error.message : 'Unknown error'}`);
      }
    }

    const scanTime = Date.now() - startTime;
    const detectionRate = totalEngines > 0 ? (weightedDetections / totalEngines) * 100 : 0;

    return this.formatUnifiedResult({
      results,
      threatsFound: [...new Set(threatsFound)],
      detectionRate,
      totalEngines,
      scanTime,
      errors
    });
  }

  private formatUnifiedResult(params: {
    results: UnifiedScanResult['providers'];
    threatsFound: string[];
    detectionRate: number;
    totalEngines: number;
    scanTime: number;
    errors: string[];
  }): UnifiedScanResult {
    const { results, threatsFound, detectionRate, totalEngines, scanTime, errors } = params;

    let overallStatus: UnifiedScanResult['overallStatus'] = 'CLEAN';
    let confidence = 0;

    // Determine overall status and confidence
    const hasMaliciousResults = Object.values(results).some(result => {
      if ('isMalicious' in result) {
        return result.isMalicious;
      }
      return false;
    });

    const hasHighConfidenceThreats = detectionRate > 70;
    const hasMediumConfidenceThreats = detectionRate > 30 && detectionRate <= 70;
    const hasLowConfidenceThreats = detectionRate > 0 && detectionRate <= 30;

    if (hasMaliciousResults || hasHighConfidenceThreats) {
      overallStatus = 'THREAT_DETECTED';
      confidence = Math.min(99, detectionRate);
    } else if (hasMediumConfidenceThreats) {
      overallStatus = 'MALICIOUS';
      confidence = Math.min(89, detectionRate + 20);
    } else if (hasLowConfidenceThreats) {
      overallStatus = 'SUSPICIOUS';
      confidence = Math.min(79, detectionRate + 30);
    } else if (errors.length > 0 && Object.keys(results).length === 0) {
      // All providers failed
      overallStatus = 'SUSPICIOUS';
      confidence = 10;
    } else {
      overallStatus = 'CLEAN';
      confidence = Math.max(0, 100 - detectionRate);
    }

    return {
      overallStatus,
      confidence,
      providers: results,
      threatsFound,
      detectionRate,
      totalEngines,
      scanTime,
      errors
    };
  }

  getProviderStatus(): {
    configured: string[];
    enabled: string[];
    capabilities: {
      fileScanning: string[];
      urlScanning: string[];
      hashScanning: string[];
    };
  } {
    const allProviders = Object.entries({
      googleSafeBrowsing: 'Google Safe Browsing',
      opswatMetaDefender: 'OPSWAT MetaDefender',
      hybridAnalysis: 'Hybrid Analysis',
      virusTotal: 'VirusTotal'
    });

    const configured = allProviders
      .filter(([key]) => {
        switch (key) {
          case 'googleSafeBrowsing': return googleSafeBrowsingAPI.isConfigured();
          case 'opswatMetaDefender': return opswatMetaDefenderAPI.isConfigured();
          case 'hybridAnalysis': return hybridAnalysisAPI.isConfigured();
          case 'virusTotal': return virusTotalAPI.isConfigured();
          default: return false;
        }
      })
      .map(([, name]) => name);

    const enabled = configured; // For now, configured = enabled

    const capabilities = {
      fileScanning: configured.filter(name => {
        switch (name) {
          case 'OPSWAT MetaDefender':
          case 'Hybrid Analysis':
          case 'VirusTotal':
            return true;
          default:
            return false;
        }
      }),
      urlScanning: configured.filter(name => {
        switch (name) {
          case 'Google Safe Browsing':
          case 'OPSWAT MetaDefender':
          case 'Hybrid Analysis':
          case 'VirusTotal':
            return true;
          default:
            return false;
        }
      }),
      hashScanning: configured.filter(name => {
        switch (name) {
          case 'OPSWAT MetaDefender':
          case 'VirusTotal':
            return true;
          default:
            return false;
        }
      })
    };

    return {
      configured,
      enabled,
      capabilities
    };
  }
}

export const scanningService = new ScanningService();