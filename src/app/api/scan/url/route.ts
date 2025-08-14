import { NextRequest, NextResponse } from 'next/server';
import { db } from '@/lib/db';
import { scanningService } from '@/lib/scanning-service';
import { Scan, ScanResult, ScanType, ScanStatus } from '@prisma/client';
import validator from 'validator';

// Helper function to validate URL
function isValidUrl(url: string): boolean {
  try {
    const urlObj = new URL(url);
    return urlObj.protocol === 'http:' || urlObj.protocol === 'https:';
  } catch {
    return false;
  }
}

export async function POST(request: NextRequest) {
  try {
    const { url } = await request.json();

    if (!url) {
      return NextResponse.json(
        { error: 'URL is required' },
        { status: 400 }
      );
    }

    // Validate URL format
    if (!isValidUrl(url)) {
      return NextResponse.json(
        { error: 'Invalid URL format' },
        { status: 400 }
      );
    }

    // Sanitize URL
    const sanitizedUrl = validator.trim(url);

    // Check for URL length
    if (sanitizedUrl.length > 2048) {
      return NextResponse.json(
        { error: 'URL too long (max 2048 characters)' },
        { status: 400 }
      );
    }

    // Create scan record in database
    const scan = await db.scan.create({
      data: {
        scanType: ScanType.URL,
        input: sanitizedUrl,
        status: ScanStatus.SCANNING,
        shareToken: generateShareToken()
      }
    });

    // Perform real URL scanning with multiple APIs
    const scanResult = await scanningService.scanUrl(sanitizedUrl);

    // Convert unified result to database format
    const scanResults: Array<{
      engine: string;
      result: string;
      threatName?: string;
      details?: string;
    }> = [];

    // Add results from each provider
    if (scanResult.providers.googleSafeBrowsing) {
      const provider = scanResult.providers.googleSafeBrowsing;
      scanResults.push({
        engine: 'Google Safe Browsing',
        result: provider.isMalicious ? 'MALICIOUS' : 'CLEAN',
        threatName: provider.threatTypes[0],
        details: `Confidence: ${(provider.confidence * 100).toFixed(1)}%`
      });
    }

    if (scanResult.providers.opswatMetaDefender) {
      const provider = scanResult.providers.opswatMetaDefender;
      scanResults.push({
        engine: 'OPSWAT MetaDefender',
        result: provider.isMalicious ? 'MALICIOUS' : 'CLEAN',
        threatName: provider.threatsFound[0],
        details: `${provider.detectionRate.toFixed(1)}% detection rate`
      });
    }

    if (scanResult.providers.hybridAnalysis) {
      const provider = scanResult.providers.hybridAnalysis;
      scanResults.push({
        engine: 'Hybrid Analysis',
        result: provider.isMalicious ? 'MALICIOUS' : 'CLEAN',
        threatName: provider.threats[0]?.threat_name,
        details: `Score: ${provider.score}/100, Verdict: ${provider.verdict}`
      });
    }

    if (scanResult.providers.virusTotal) {
      const provider = scanResult.providers.virusTotal;
      scanResults.push({
        engine: 'VirusTotal',
        result: provider.isMalicious ? 'MALICIOUS' : 'CLEAN',
        threatName: provider.threatsFound[0],
        details: `${provider.positives}/${provider.total} engines detected`
      });
    }

    // If no real providers worked, provide fallback info
    if (scanResults.length === 0) {
      scanResults.push({
        engine: 'System',
        result: scanResult.overallStatus === 'CLEAN' ? 'CLEAN' : 'SUSPICIOUS',
        details: scanResult.errors.join('; ') || 'No scanning providers available'
      });
    }

    // Save scan results to database
    for (const result of scanResults) {
      await db.scanResult.create({
        data: {
          scanId: scan.id,
          engine: result.engine,
          result: result.result,
          threatName: result.threatName,
          details: result.details
        }
      });
    }

    // Update scan status
    await db.scan.update({
      where: { id: scan.id },
      data: { status: ScanStatus.COMPLETED }
    });

    // Generate categories based on URL characteristics
    const urlObj = new URL(sanitizedUrl);
    const urlLower = sanitizedUrl.toLowerCase();
    const categories = [];
    if (urlLower.includes('bank') || urlLower.includes('finance')) {
      categories.push('Financial');
    }
    if (urlLower.includes('social') || urlLower.includes('facebook') || urlLower.includes('twitter')) {
      categories.push('Social Media');
    }
    if (urlLower.includes('shop') || urlLower.includes('store') || urlLower.includes('buy')) {
      categories.push('E-commerce');
    }
    if (urlLower.includes('news') || urlLower.includes('blog')) {
      categories.push('News/Media');
    }
    if (categories.length === 0) {
      categories.push('General');
    }

    return NextResponse.json({
      scanId: scan.id,
      shareToken: scan.shareToken,
      status: scan.status,
      overallStatus: scanResult.overallStatus,
      confidence: scanResult.confidence,
      detectionRate: scanResult.detectionRate,
      totalEngines: scanResult.totalEngines,
      scanTime: scanResult.scanTime,
      results: scanResults,
      threatsFound: scanResult.threatsFound,
      errors: scanResult.errors,
      providers: Object.keys(scanResult.providers),
      reputationScore: scanResult.confidence * 100,
      categories,
      url: sanitizedUrl
    });

  } catch (error) {
    console.error('URL scan error:', error);
    return NextResponse.json(
      { error: 'Internal server error' },
      { status: 500 }
    );
  }
}

// Helper function to generate share token
function generateShareToken(): string {
  return Math.random().toString(36).substring(2, 15) + 
         Math.random().toString(36).substring(2, 15);
}