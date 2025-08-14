"use client";

import { useState } from "react";
import { Hash, Shield, AlertTriangle, CheckCircle, Search, Copy } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useToast } from "@/hooks/use-toast";

interface HashLookupResult {
  id: string;
  hash: string;
  hashType: "MD5" | "SHA1" | "SHA256";
  status: "found" | "not_found" | "error";
  isMalicious: boolean;
  detectionRate: number;
  totalEngines: number;
  scanDate?: Date;
  results: Array<{
    engine: string;
    result: string;
    threatName?: string;
    version?: string;
    update?: string;
  }>;
  fileNames?: string[];
  fileTypes?: string[];
  fileSizes?: string[];
}

export default function HashScanner() {
  const [hashInput, setHashInput] = useState("");
  const [lookupResults, setLookupResults] = useState<HashLookupResult[]>([]);
  const [isSearching, setIsSearching] = useState(false);
  const { toast } = useToast();

  const detectHashType = (hash: string): "MD5" | "SHA1" | "SHA256" | null => {
    const cleanHash = hash.replace(/[^a-fA-F0-9]/g, '');
    
    if (cleanHash.length === 32) return "MD5";
    if (cleanHash.length === 40) return "SHA1";
    if (cleanHash.length === 64) return "SHA256";
    
    return null;
  };

  const isValidHash = (hash: string) => {
    const cleanHash = hash.replace(/[^a-fA-F0-9]/g, '');
    const hashType = detectHashType(cleanHash);
    return hashType !== null && cleanHash.length === hash.length;
  };

  const lookupHash = async () => {
    if (!hashInput.trim()) {
      toast({
        title: "Error",
        description: "Please enter a hash to lookup",
        variant: "destructive",
      });
      return;
    }

    const cleanHash = hashInput.replace(/[^a-fA-F0-9]/g, '');
    
    if (!isValidHash(cleanHash)) {
      toast({
        title: "Error",
        description: "Please enter a valid MD5, SHA1, or SHA256 hash",
        variant: "destructive",
      });
      return;
    }

    setIsSearching(true);
    
    try {
      const hashType = detectHashType(cleanHash)!;
      const response = await fetch('/api/scan/hash', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ hash: cleanHash, hashType }),
      });

      const result = await response.json();
      
      const lookupResult: HashLookupResult = {
        id: result.lookupId || Date.now().toString(),
        hash: cleanHash,
        hashType: hashType,
        status: result.status,
        isMalicious: result.isMalicious || false,
        detectionRate: result.detectionRate || 0,
        totalEngines: result.totalEngines || 0,
        scanDate: result.scanDate ? new Date(result.scanDate) : undefined,
        results: result.results || [],
        fileNames: result.fileNames || [],
        fileTypes: result.fileTypes || [],
        fileSizes: result.fileSizes || []
      };

      setLookupResults([lookupResult]);
    } catch (error) {
      console.error('Lookup failed:', error);
      const lookupResult: HashLookupResult = {
        id: Date.now().toString(),
        hash: cleanHash,
        hashType: detectHashType(cleanHash)!,
        status: 'error',
        isMalicious: false,
        detectionRate: 0,
        totalEngines: 0,
        results: [{
          engine: 'System',
          result: 'ERROR',
          details: 'Failed to lookup hash. Please try again.'
        }]
      };
      setLookupResults([lookupResult]);
    } finally {
      setIsSearching(false);
    }
  };

  const getStatusIcon = (status: string, isMalicious: boolean) => {
    if (status === 'error') return <AlertTriangle className="w-4 h-4 text-red-500" />;
    if (status === 'not_found') return <Shield className="w-4 h-4 text-gray-500" />;
    if (isMalicious) return <AlertTriangle className="w-4 h-4 text-red-500" />;
    return <CheckCircle className="w-4 h-4 text-green-500" />;
  };

  const getResultBadge = (result: string) => {
    switch (result) {
      case 'CLEAN':
        return <Badge variant="secondary" className="bg-green-100 text-green-800">Clean</Badge>;
      case 'MALICIOUS':
        return <Badge variant="destructive">Malicious</Badge>;
      case 'SUSPICIOUS':
        return <Badge variant="outline" className="border-yellow-400 text-yellow-700">Suspicious</Badge>;
      case 'ERROR':
        return <Badge variant="outline" className="border-red-400 text-red-700">Error</Badge>;
      default:
        return <Badge variant="outline">Unknown</Badge>;
    }
  };

  const getDetectionRateBadge = (rate: number, total: number) => {
    if (rate === 0) return <Badge variant="secondary" className="bg-green-100 text-green-800">Clean</Badge>;
    if (rate < total * 0.3) return <Badge variant="outline" className="border-yellow-400 text-yellow-700">Low Risk</Badge>;
    if (rate < total * 0.7) return <Badge variant="outline" className="border-orange-400 text-orange-700">Medium Risk</Badge>;
    return <Badge variant="destructive">High Risk</Badge>;
  };

  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
    toast({
      title: "Copied",
      description: "Hash copied to clipboard",
    });
  };

  const handleKeyPress = (e: React.KeyboardEvent) => {
    if (e.key === 'Enter') {
      lookupHash();
    }
  };

  const formatHash = (hash: string, type: string) => {
    if (type === "MD5") return hash.match(/.{1,4}/g)?.join(' ') || hash;
    if (type === "SHA1") return hash.match(/.{1,4}/g)?.join(' ') || hash;
    if (type === "SHA256") return hash.match(/.{1,4}/g)?.join(' ') || hash;
    return hash;
  };

  return (
    <div className="space-y-6">
      {/* Hash Input */}
      <div className="space-y-4">
        <div>
          <Label htmlFor="hash">Enter hash to lookup</Label>
          <p className="text-sm text-gray-500 mt-1">
            Search for known threats by MD5, SHA1, or SHA256 hash
          </p>
        </div>
        <div className="flex space-x-2">
          <Input
            id="hash"
            type="text"
            placeholder="d41d8cd98f00b204e9800998ecf8427e"
            value={hashInput}
            onChange={(e) => setHashInput(e.target.value)}
            onKeyPress={handleKeyPress}
            className="flex-1 font-mono"
          />
          <Button 
            onClick={lookupHash} 
            disabled={isSearching}
          >
            {isSearching ? (
              <>
                <Search className="w-4 h-4 mr-2 animate-pulse" />
                Searching...
              </>
            ) : (
              <>
                <Search className="w-4 h-4 mr-2" />
                Lookup
              </>
            )}
          </Button>
        </div>
      </div>

      {/* Lookup Results */}
      {lookupResults.length > 0 && (
        <div className="space-y-4">
          <h3 className="text-lg font-semibold">Lookup Results</h3>
          {lookupResults.map((result) => (
            <div key={result.id} className="border rounded-lg p-6 space-y-4">
              {/* Hash Info */}
              <div className="flex items-center justify-between">
                <div className="flex items-center space-x-3">
                  {getStatusIcon(result.status, result.isMalicious)}
                  <div>
                    <div className="flex items-center space-x-2">
                      <h4 className="font-medium">{result.hashType}</h4>
                      <Button
                        variant="ghost"
                        size="sm"
                        onClick={() => copyToClipboard(result.hash)}
                        className="h-6 w-6 p-0"
                      >
                        <Copy className="w-3 h-3" />
                      </Button>
                    </div>
                    <p className="text-xs font-mono text-gray-500">
                      {formatHash(result.hash, result.hashType)}
                    </p>
                  </div>
                </div>
                {result.status === 'found' && (
                  <div className="flex items-center space-x-2">
                    <span className="text-sm text-gray-500">
                      {result.detectionRate}/{result.totalEngines} detections
                    </span>
                    {getDetectionRateBadge(result.detectionRate, result.totalEngines)}
                  </div>
                )}
              </div>

              {/* Status */}
              {result.status === 'not_found' && (
                <Alert>
                  <Shield className="h-4 w-4" />
                  <AlertDescription>
                    Hash not found in threat databases. This may indicate a clean file or one that hasn't been analyzed before.
                  </AlertDescription>
                </Alert>
              )}

              {result.status === 'error' && (
                <Alert variant="destructive">
                  <AlertTriangle className="h-4 w-4" />
                  <AlertDescription>
                    Failed to lookup hash. Please check the hash format and try again.
                  </AlertDescription>
                </Alert>
              )}

              {/* File Information */}
              {result.status === 'found' && (
                <Tabs defaultValue="results" className="w-full">
                  <TabsList className="grid w-full grid-cols-2">
                    <TabsTrigger value="results">Detection Results</TabsTrigger>
                    <TabsTrigger value="info">File Information</TabsTrigger>
                  </TabsList>

                  <TabsContent value="results" className="space-y-3">
                    <div className="space-y-2">
                      <h5 className="font-medium">Antivirus Engine Results</h5>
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
                            {engineResult.version && (
                              <p className="text-xs text-gray-500">v{engineResult.version}</p>
                            )}
                          </div>
                        </div>
                      ))}
                    </div>
                  </TabsContent>

                  <TabsContent value="info" className="space-y-4">
                    {result.fileNames && result.fileNames.length > 0 && (
                      <div>
                        <h5 className="font-medium mb-2">Known File Names</h5>
                        <div className="space-y-1">
                          {result.fileNames.map((fileName, index) => (
                            <p key={index} className="text-sm text-gray-600 font-mono">{fileName}</p>
                          ))}
                        </div>
                      </div>
                    )}

                    {result.fileTypes && result.fileTypes.length > 0 && (
                      <div>
                        <h5 className="font-medium mb-2">File Types</h5>
                        <div className="flex flex-wrap gap-2">
                          {result.fileTypes.map((fileType, index) => (
                            <Badge key={index} variant="outline">
                              {fileType}
                            </Badge>
                          ))}
                        </div>
                      </div>
                    )}

                    {result.fileSizes && result.fileSizes.length > 0 && (
                      <div>
                        <h5 className="font-medium mb-2">File Sizes</h5>
                        <div className="space-y-1">
                          {result.fileSizes.map((fileSize, index) => (
                            <p key={index} className="text-sm text-gray-600">{fileSize}</p>
                          ))}
                        </div>
                      </div>
                    )}

                    {result.scanDate && (
                      <div>
                        <h5 className="font-medium mb-2">Last Scan</h5>
                        <p className="text-sm text-gray-600">
                          {result.scanDate.toLocaleString()}
                        </p>
                      </div>
                    )}
                  </TabsContent>
                </Tabs>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}