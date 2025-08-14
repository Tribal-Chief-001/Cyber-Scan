import validator from 'validator';
import { createHash, randomBytes } from 'crypto';

// Security utility functions for the cybersecurity scanning application

export class SecurityUtils {
  /**
   * Sanitize input string to prevent XSS and injection attacks
   */
  static sanitizeInput(input: string): string {
    if (!input) return '';
    
    // Remove potentially dangerous characters
    return validator.escape(input.trim());
  }

  /**
   * Validate and sanitize URL
   */
  static sanitizeUrl(url: string): string | null {
    if (!url) return null;
    
    try {
      // Basic URL validation
      if (!validator.isURL(url, {
        protocols: ['http', 'https'],
        require_protocol: true,
        allow_underscores: false,
        allow_trailing_dot: false
      })) {
        return null;
      }

      // Remove potential URL fragments that could be used for XSS
      const urlObj = new URL(url);
      urlObj.hash = '';
      
      return urlObj.toString();
    } catch {
      return null;
    }
  }

  /**
   * Validate file type and extension
   */
  static validateFileType(fileName: string, mimeType: string): boolean {
    const allowedExtensions = [
      '.exe', '.dll', '.bin', '.apk', '.pdf', '.doc', '.docx', 
      '.xls', '.xlsx', '.ppt', '.pptx', '.zip', '.rar', '.7z',
      '.js', '.html', '.php', '.py', '.jpg', '.jpeg', '.png', '.gif', '.bmp'
    ];

    const allowedMimeTypes = [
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

    const fileExtension = fileName.toLowerCase().substring(fileName.lastIndexOf('.'));
    
    return allowedExtensions.includes(fileExtension) && allowedMimeTypes.includes(mimeType);
  }

  /**
   * Validate hash format (MD5, SHA1, SHA256)
   */
  static validateHash(hash: string, type: 'MD5' | 'SHA1' | 'SHA256'): boolean {
    const cleanHash = hash.replace(/[^a-fA-F0-9]/g, '');
    
    switch (type) {
      case 'MD5':
        return /^[a-fA-F0-9]{32}$/.test(cleanHash);
      case 'SHA1':
        return /^[a-fA-F0-9]{40}$/.test(cleanHash);
      case 'SHA256':
        return /^[a-fA-F0-9]{64}$/.test(cleanHash);
      default:
        return false;
    }
  }

  /**
   * Generate secure random token
   */
  static generateSecureToken(length: number = 32): string {
    return randomBytes(length).toString('hex');
  }

  /**
   * Calculate file hash
   */
  static async calculateFileHash(buffer: Buffer, algorithm: 'sha256' | 'sha1' | 'md5' = 'sha256'): Promise<string> {
    return createHash(algorithm).update(buffer).digest('hex');
  }

  /**
   * Check for suspicious file patterns
   */
  static analyzeFilePatterns(fileName: string, content: Buffer): {
    isSuspicious: boolean;
    reasons: string[];
    riskScore: number;
  } {
    const reasons: string[] = [];
    let riskScore = 0;

    // Check filename for suspicious patterns
    const suspiciousNames = [
      'trojan', 'virus', 'malware', 'keylogger', 'spyware',
      'backdoor', 'rootkit', 'worm', 'botnet', 'ransom'
    ];

    const fileNameLower = fileName.toLowerCase();
    suspiciousNames.forEach(name => {
      if (fileNameLower.includes(name)) {
        reasons.push(`Suspicious filename pattern: ${name}`);
        riskScore += 20;
      }
    });

    // Check for double extensions
    const extensions = fileName.split('.');
    if (extensions.length > 2) {
      reasons.push('Multiple file extensions detected');
      riskScore += 15;
    }

    // Check for executable with document extension
    if (extensions[extensions.length - 1].toLowerCase() === 'exe' && 
        ['doc', 'pdf', 'jpg', 'txt'].includes(extensions[extensions.length - 2]?.toLowerCase())) {
      reasons.push('Executable disguised as document');
      riskScore += 30;
    }

    // Check file size (very large files might be suspicious)
    if (content.length > 50 * 1024 * 1024) { // > 50MB
      reasons.push('Large file size');
      riskScore += 10;
    }

    // Check for common malware signatures in content (simplified)
    const contentStr = content.toString('latin1').toLowerCase();
    const suspiciousStrings = [
      'createfile', 'writeprocessmemory', 'virtualallocex',
      'setwindowshookex', 'getasynckeystate', 'findwindow'
    ];

    suspiciousStrings.forEach(str => {
      if (contentStr.includes(str)) {
        reasons.push(`Suspicious string found: ${str}`);
        riskScore += 25;
      }
    });

    return {
      isSuspicious: riskScore > 50,
      reasons,
      riskScore: Math.min(riskScore, 100)
    };
  }

  /**
   * Validate API key format
   */
  static validateApiKey(apiKey: string): boolean {
    // Basic API key validation (32-character hex string)
    return /^[a-fA-F0-9]{32}$/.test(apiKey);
  }

  /**
   * Rate limiting helper
   */
  static createRateLimitKey(identifier: string, action: string): string {
    return `${identifier}:${action}:${new Date().getHours()}`;
  }

  /**
   * Sanitize error messages for client display
   */
  static sanitizeErrorMessage(error: any): string {
    if (typeof error === 'string') {
      // Remove potentially sensitive information
      return error.replace(/\/.*?\//g, '[PATH]').replace(/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/g, '[IP]');
    }
    
    if (error instanceof Error) {
      return error.message.replace(/\/.*?\//g, '[PATH]').replace(/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/g, '[IP]');
    }
    
    return 'An unexpected error occurred';
  }

  /**
   * Check for common phishing URL patterns
   */
  static analyzeUrlForPhishing(url: string): {
    isSuspicious: boolean;
    reasons: string[];
    riskScore: number;
  } {
    const reasons: string[] = [];
    let riskScore = 0;

    try {
      const urlObj = new URL(url);
      const hostname = urlObj.hostname.toLowerCase();

      // Check for IP address instead of domain
      if (/^\d+\.\d+\.\d+\.\d+$/.test(hostname)) {
        reasons.push('URL uses IP address instead of domain name');
        riskScore += 25;
      }

      // Check for suspicious TLDs
      const suspiciousTlds = ['.tk', '.ml', '.ga', '.cf', '.gq', '.top', '.click'];
      suspiciousTlds.forEach(tld => {
        if (hostname.endsWith(tld)) {
          reasons.push(`Suspicious TLD: ${tld}`);
          riskScore += 15;
        }
      });

      // Check for long domain names
      if (hostname.length > 50) {
        reasons.push('Unusually long domain name');
        riskScore += 10;
      }

      // Check for excessive subdomains
      const subdomainCount = hostname.split('.').length - 2;
      if (subdomainCount > 3) {
        reasons.push('Excessive subdomains');
        riskScore += 10;
      }

      // Check for suspicious keywords
      const suspiciousKeywords = [
        'login', 'signin', 'account', 'verify', 'secure', 'update',
        'banking', 'paypal', 'amazon', 'microsoft', 'apple', 'support'
      ];

      suspiciousKeywords.forEach(keyword => {
        if (hostname.includes(keyword)) {
          reasons.push(`Suspicious keyword in domain: ${keyword}`);
          riskScore += 5;
        }
      });

      // Check for unusual port
      if (urlObj.port && !['80', '443'].includes(urlObj.port)) {
        reasons.push('Unusual port number');
        riskScore += 15;
      }

      // Check for URL shorteners
      const shorteners = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl'];
      if (shorteners.some(shortener => hostname === shortener || hostname.endsWith(`.${shortener}`))) {
        reasons.push('URL shortener detected');
        riskScore += 10;
      }

    } catch (error) {
      reasons.push('Invalid URL format');
      riskScore += 20;
    }

    return {
      isSuspicious: riskScore > 30,
      reasons,
      riskScore: Math.min(riskScore, 100)
    };
  }
}