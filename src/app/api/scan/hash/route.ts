import { NextRequest, NextResponse } from 'next/server';
import { db } from '@/lib/db';
import { scanningService } from '@/lib/scanning-service';
import { Scan, ScanResult, ScanType, ScanStatus } from '@prisma/client';

// Helper function to validate hash format
function isValidHash(hash: string, type: 'MD5' | 'SHA1' | 'SHA256'): boolean {
  const cleanHash = hash.replace(/[^a-fA-F0-9]/g, '');
  
  switch (type) {
    case 'MD5':
      return cleanHash.length === 32 && /^[a-fA-F0-9]{32}$/.test(cleanHash);
    case 'SHA1':
      return cleanHash.length === 40 && /^[a-fA-F0-9]{40}$/.test(cleanHash);
    case 'SHA256':
      return cleanHash.length === 64 && /^[a-fA-F0-9]{64}$/.test(cleanHash);
    default:
      return false;
  }
}

export async function POST(request: NextRequest) {
  try {
    const { hash, hashType } = await request.json();

    if (!hash || !hashType) {
      return NextResponse.json(
        { error: 'Hash and hash type are required' },
        { status: 400 }
      );
    }

    // Validate hash type
    if (!['MD5', 'SHA1', 'SHA256'].includes(hashType)) {
      return NextResponse.json(
        { error: 'Invalid hash type. Must be MD5, SHA1, or SHA256' },
        { status: 400 }
      );
    }

    // Validate hash format
    if (!isValidHash(hash, hashType as 'MD5' | 'SHA1' | 'SHA256')) {
      return NextResponse.json(
        { error: `Invalid ${hashType} hash format` },
        { status: 400 }
      );
    }

    // Clean hash input
    const cleanHash = hash.replace(/[^a-fA-F0-9]/g, '').toLowerCase();

    // Create scan record in database
    const scan = await db.scan.create({
      data: {
        scanType: ScanType.HASH,
        input: cleanHash,
        status: ScanStatus.SCANNING,
        shareToken: generateShareToken()
      }
    });

    // Perform real hash lookup with multiple APIs
    const scanResult = await scanningService.scanHash(cleanHash, hashType as 'MD5' | 'SHA1' | 'SHA256');

    // Convert unified result to database format
    const scanResults: Array<{
      engine: string;
      result: string;
      threatName?: string;
      details?: string;
    }> = [];

    // Add results from each provider
    if (scanResult.providers.opswatMetaDefender) {
      const provider = scanResult.providers.opswatMetaDefender;
      scanResults.push({
        engine: 'OPSWAT MetaDefender',
        result: provider.isMalicious ? 'MALICIOUS' : 'CLEAN',
        threatName: provider.threatsFound[0],
        details: `${provider.detectionRate.toFixed(1)}% detection rate`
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

    // Save lookup results to database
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

    return NextResponse.json({
      lookupId: scan.id,
      shareToken: scan.shareToken,
      status: scanResult.overallStatus === 'CLEAN' ? 'not_found' : 'found',
      isMalicious: scanResult.overallStatus !== 'CLEAN',
      detectionRate: scanResult.detectionRate,
      totalEngines: scanResult.totalEngines,
      scanTime: scanResult.scanTime,
      results: scanResults,
      threatsFound: scanResult.threatsFound,
      errors: scanResult.errors,
      providers: Object.keys(scanResult.providers),
      confidence: scanResult.confidence,
      hash: cleanHash,
      hashType: hashType
    });

  } catch (error) {
    console.error('Hash lookup error:', error);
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