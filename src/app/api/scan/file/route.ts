import { NextRequest, NextResponse } from 'next/server';
import { writeFile, mkdir } from 'fs/promises';
import { join } from 'path';
import { existsSync } from 'fs';
import { createHash } from 'crypto';
import { db } from '@/lib/db';
import { scanningService } from '@/lib/scanning-service';
import { Scan, ScanResult, ScanType, ScanStatus } from '@prisma/client';

// Helper function to calculate file hash
async function calculateFileHash(buffer: Buffer): Promise<string> {
  return createHash('sha256').update(buffer).digest('hex');
}

export async function POST(request: NextRequest) {
  try {
    const data = await request.formData();
    const file: File | null = data.get('file') as unknown as File;

    if (!file) {
      return NextResponse.json(
        { error: 'No file provided' },
        { status: 400 }
      );
    }

    // Validate file size (max 50MB)
    if (file.size > 50 * 1024 * 1024) {
      return NextResponse.json(
        { error: 'File size exceeds 50MB limit' },
        { status: 400 }
      );
    }

    // Validate file type
    const allowedTypes = [
      'application/octet-stream',
      'application/x-msdownload',
      'application/pdf',
      'application/msword',
      'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
      'application/vnd.ms-excel',
      'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
      'application/zip',
      'application/x-zip-compressed',
      'text/plain',
      'text/html',
      'application/javascript',
      'image/jpeg',
      'image/png',
      'image/gif'
    ];

    if (!allowedTypes.includes(file.type) && !file.name.match(/\.(exe|dll|bin|apk|pdf|doc|docx|xls|xlsx|ppt|pptx|zip|rar|7z|js|html|php|py|jpg|jpeg|png|gif|bmp)$/i)) {
      return NextResponse.json(
        { error: 'File type not allowed' },
        { status: 400 }
      );
    }

    // Convert file to buffer
    const bytes = await file.arrayBuffer();
    const buffer = Buffer.from(bytes);

    // Calculate file hash
    const fileHash = await calculateFileHash(buffer);

    // Create upload directory if it doesn't exist
    const uploadDir = join(process.cwd(), 'uploads');
    if (!existsSync(uploadDir)) {
      await mkdir(uploadDir, { recursive: true });
    }

    // Save file (in production, you'd use S3 or similar)
    const fileName = `${Date.now()}-${file.name}`;
    const filePath = join(uploadDir, fileName);
    await writeFile(filePath, buffer);

    // Create scan record in database
    const scan = await db.scan.create({
      data: {
        scanType: ScanType.FILE,
        input: filePath,
        status: ScanStatus.SCANNING,
        shareToken: generateShareToken()
      }
    });

    // Perform real scanning with multiple APIs
    const scanResult = await scanningService.scanFile(buffer, file.name);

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

    return NextResponse.json({
      scanId: scan.id,
      shareToken: scan.shareToken,
      hash: fileHash,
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
      fileName: file.name,
      fileSize: file.size,
      fileType: file.type
    });

  } catch (error) {
    console.error('File scan error:', error);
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