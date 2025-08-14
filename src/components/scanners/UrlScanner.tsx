"use client";

import { useState } from "react";
import { Link, Shield, AlertTriangle, CheckCircle, ExternalLink, Copy } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Progress } from "@/components/ui/progress";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { useToast } from "@/hooks/use-toast";

interface UrlScanResult {
  id: string;
  url: string;
  status: "pending" | "scanning" | "completed" | "failed";
  results: Array<{
    engine: string;
    result: string;
    threatName?: string;
    details?: string;
  }>;
  scanTime?: Date;
  reputationScore?: number;
  categories?: string[];
}

export default function UrlScanner() {
  const [url, setUrl] = useState("");
  const [scanResults, setScanResults] = useState<UrlScanResult[]>([]);
  const [isScanning, setIsScanning] = useState(false);
  const { toast } = useToast();

  const isValidUrl = (string: string) => {
    try {
      new URL(string);
      return true;
    } catch (_) {
      return false;
    }
  };

  const scanUrl = async () => {
    if (!url.trim()) {
      toast({
        title: "Error",
        description: "Please enter a URL to scan",
        variant: "destructive",
      });
      return;
    }

    if (!isValidUrl(url)) {
      toast({
        title: "Error",
        description: "Please enter a valid URL",
        variant: "destructive",
      });
      return;
    }

    setIsScanning(true);
    
    try {
      const response = await fetch('/api/scan/url', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ url }),
      });

      const result = await response.json();
      
      const scanResult: UrlScanResult = {
        id: result.scanId,
        url: url,
        status: result.status,
        results: result.results || [],
        reputationScore: result.reputationScore,
        categories: result.categories,
        scanTime: new Date()
      };

      setScanResults([scanResult]);
    } catch (error) {
      console.error('Scan failed:', error);
      const scanResult: UrlScanResult = {
        id: Date.now().toString(),
        url: url,
        status: 'failed',
        results: [{
          engine: 'System',
          result: 'ERROR',
          details: 'Failed to scan URL. Please try again.'
        }],
        scanTime: new Date()
      };
      setScanResults([scanResult]);
    } finally {
      setIsScanning(false);
    }
  };

  const getStatusIcon = (status: string) => {
    switch (status) {
      case 'completed':
        return <CheckCircle className="w-4 h-4 text-green-500" />;
      case 'scanning':
        return <Shield className="w-4 h-4 text-blue-500 animate-pulse" />;
      case 'failed':
        return <AlertTriangle className="w-4 h-4 text-red-500" />;
      default:
        return <Shield className="w-4 h-4 text-gray-500" />;
    }
  };

  const getResultBadge = (result: string) => {
    switch (result) {
      case 'CLEAN':
        return <Badge variant="secondary" className="bg-green-100 text-green-800">Clean</Badge>;
      case 'MALICIOUS':
        return <Badge variant="destructive">Malicious</Badge>;
      case 'SUSPICIOUS':
        return <Badge variant="outline" className="border-yellow-400 text-yellow-700">Suspicious</Badge>;
      case 'PHISHING':
        return <Badge variant="destructive">Phishing</Badge>;
      case 'ERROR':
        return <Badge variant="outline" className="border-red-400 text-red-700">Error</Badge>;
      default:
        return <Badge variant="outline">Unknown</Badge>;
    }
  };

  const getReputationBadge = (score: number) => {
    if (score >= 80) return <Badge variant="secondary" className="bg-green-100 text-green-800">Excellent</Badge>;
    if (score >= 60) return <Badge variant="outline" className="border-blue-400 text-blue-700">Good</Badge>;
    if (score >= 40) return <Badge variant="outline" className="border-yellow-400 text-yellow-700">Fair</Badge>;
    if (score >= 20) return <Badge variant="outline" className="border-orange-400 text-orange-700">Poor</Badge>;
    return <Badge variant="destructive">Dangerous</Badge>;
  };

  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
    toast({
      title: "Copied",
      description: "URL copied to clipboard",
    });
  };

  const handleKeyPress = (e: React.KeyboardEvent) => {
    if (e.key === 'Enter') {
      scanUrl();
    }
  };

  return (
    <div className="space-y-6">
      {/* URL Input */}
      <div className="space-y-4">
        <div>
          <Label htmlFor="url">Enter URL to scan</Label>
          <p className="text-sm text-gray-500 mt-1">
            Check for phishing, malware, and other security threats
          </p>
        </div>
        <div className="flex space-x-2">
          <Input
            id="url"
            type="url"
            placeholder="https://example.com"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            onKeyPress={handleKeyPress}
            className="flex-1"
          />
          <Button 
            onClick={scanUrl} 
            disabled={isScanning}
          >
            {isScanning ? (
              <>
                <Shield className="w-4 h-4 mr-2 animate-pulse" />
                Scanning...
              </>
            ) : (
              <>
                <Shield className="w-4 h-4 mr-2" />
                Scan URL
              </>
            )}
          </Button>
        </div>
      </div>

      {/* Scan Results */}
      {scanResults.length > 0 && (
        <div className="space-y-4">
          <h3 className="text-lg font-semibold">Scan Results</h3>
          {scanResults.map((result) => (
            <div key={result.id} className="border rounded-lg p-6 space-y-4">
              {/* URL Info */}
              <div className="flex items-center justify-between">
                <div className="flex items-center space-x-3">
                  {getStatusIcon(result.status)}
                  <div className="flex-1">
                    <div className="flex items-center space-x-2">
                      <h4 className="font-medium truncate">{result.url}</h4>
                      <Button
                        variant="ghost"
                        size="sm"
                        onClick={() => copyToClipboard(result.url)}
                        className="h-6 w-6 p-0"
                      >
                        <Copy className="w-3 h-3" />
                      </Button>
                    </div>
                    <p className="text-sm text-gray-500">
                      Scanned on {result.scanTime?.toLocaleString()}
                    </p>
                  </div>
                </div>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => window.open(result.url, '_blank')}
                >
                  <ExternalLink className="w-4 h-4 mr-1" />
                  Visit
                </Button>
              </div>

              {/* Progress */}
              {result.status === 'scanning' && (
                <Progress value={60} className="w-full" />
              )}

              {/* Reputation Score */}
              {result.reputationScore !== undefined && (
                <div className="flex items-center justify-between p-3 bg-gray-50 rounded">
                  <div>
                    <span className="font-medium">Reputation Score</span>
                    <p className="text-sm text-gray-500">
                      Based on multiple security databases
                    </p>
                  </div>
                  <div className="flex items-center space-x-2">
                    <span className="text-2xl font-bold">{result.reputationScore}/100</span>
                    {getReputationBadge(result.reputationScore)}
                  </div>
                </div>
              )}

              {/* Categories */}
              {result.categories && result.categories.length > 0 && (
                <div className="space-y-2">
                  <h5 className="font-medium">Categories</h5>
                  <div className="flex flex-wrap gap-2">
                    {result.categories.map((category, index) => (
                      <Badge key={index} variant="outline">
                        {category}
                      </Badge>
                    ))}
                  </div>
                </div>
              )}

              {/* Engine Results */}
              <div className="space-y-3">
                <h5 className="font-medium">Engine Results</h5>
                {result.results.map((engineResult, index) => (
                  <div key={index} className="flex items-center justify-between p-3 bg-gray-50 rounded">
                    <div className="flex items-center space-x-3">
                      <span className="font-medium">{engineResult.engine}</span>
                      {getResultBadge(engineResult.result)}
                    </div>
                    <div className="text-right">
                      {engineResult.threatName && (
                        <p className="text-sm font-medium text-red-600">{engineResult.threatName}</p>
                      )}
                      {engineResult.details && (
                        <p className="text-xs text-gray-500">{engineResult.details}</p>
                      )}
                    </div>
                  </div>
                ))}
              </div>

              {/* Overall Status */}
              {result.status === 'completed' && (
                <Alert>
                  <Shield className="h-4 w-4" />
                  <AlertDescription>
                    URL scan completed. This URL is {result.results.some(r => r.result === 'MALICIOUS' || r.result === 'PHISHING') ? 'potentially dangerous' : 'safe'}.
                  </AlertDescription>
                </Alert>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}