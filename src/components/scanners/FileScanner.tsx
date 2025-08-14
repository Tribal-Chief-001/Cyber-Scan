"use client";

import { useCallback, useState } from "react";
import { useDropzone } from "react-dropzone";
import { Upload, File, X, Shield, AlertTriangle, CheckCircle } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Progress } from "@/components/ui/progress";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";

interface FileWithPreview extends File {
  preview: string;
}

interface ScanResult {
  id: string;
  fileName: string;
  fileSize: number;
  fileType: string;
  hash: string;
  status: "pending" | "scanning" | "completed" | "failed";
  results: Array<{
    engine: string;
    result: string;
    threatName?: string;
    details?: string;
  }>;
  scanTime?: Date;
}

export default function FileScanner() {
  const [files, setFiles] = useState<FileWithPreview[]>([]);
  const [scanResults, setScanResults] = useState<ScanResult[]>([]);
  const [isScanning, setIsScanning] = useState(false);

  const onDrop = useCallback((acceptedFiles: File[]) => {
    const filesWithPreview = acceptedFiles.map(file =>
      Object.assign(file, {
        preview: URL.createObjectURL(file)
      })
    );
    setFiles(filesWithPreview);
  }, []);

  const { getRootProps, getInputProps, isDragActive } = useDropzone({
    onDrop,
    accept: {
      'application/*': ['.exe', '.dll', '.bin', '.apk'],
      'text/*': ['.js', '.html', '.php', '.py'],
      'application/pdf': ['.pdf'],
      'application/msword': ['.doc', '.docx'],
      'application/vnd.ms-excel': ['.xls', '.xlsx'],
      'application/vnd.ms-powerpoint': ['.ppt', '.pptx'],
      'application/zip': ['.zip', '.rar', '.7z'],
      'image/*': ['.jpg', '.jpeg', '.png', '.gif', '.bmp']
    },
    maxSize: 50 * 1024 * 1024, // 50MB
    multiple: false
  });

  const removeFile = (index: number) => {
    const newFiles = [...files];
    URL.revokeObjectURL(newFiles[index].preview);
    newFiles.splice(index, 1);
    setFiles(newFiles);
  };

  const scanFiles = async () => {
    if (files.length === 0) return;

    setIsScanning(true);
    
    try {
      const formData = new FormData();
      formData.append('file', files[0]);

      const response = await fetch('/api/scan/file', {
        method: 'POST',
        body: formData,
      });

      const result = await response.json();
      
      const scanResult: ScanResult = {
        id: result.scanId,
        fileName: files[0].name,
        fileSize: files[0].size,
        fileType: files[0].type,
        hash: result.hash,
        status: result.status,
        results: result.results || [],
        scanTime: new Date()
      };

      setScanResults([scanResult]);
    } catch (error) {
      console.error('Scan failed:', error);
      const scanResult: ScanResult = {
        id: Date.now().toString(),
        fileName: files[0].name,
        fileSize: files[0].size,
        fileType: files[0].type,
        hash: '',
        status: 'failed',
        results: [{
          engine: 'System',
          result: 'ERROR',
          details: 'Failed to scan file. Please try again.'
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
      case 'ERROR':
        return <Badge variant="outline" className="border-red-400 text-red-700">Error</Badge>;
      default:
        return <Badge variant="outline">Unknown</Badge>;
    }
  };

  return (
    <div className="space-y-6">
      {/* File Upload Area */}
      <div
        {...getRootProps()}
        className={`border-2 border-dashed rounded-lg p-6 sm:p-8 text-center cursor-pointer transition-colors ${
          isDragActive
            ? "border-primary bg-primary/5"
            : "border-gray-300 hover:border-gray-400"
        }`}
      >
        <input {...getInputProps()} />
        <Upload className="mx-auto h-10 w-10 sm:h-12 sm:w-12 text-gray-400 mb-3 sm:mb-4" />
        {isDragActive ? (
          <p className="text-base sm:text-lg">Drop the file here...</p>
        ) : (
          <div>
            <p className="text-base sm:text-lg mb-2">Drag & drop a file here, or click to select</p>
            <p className="text-xs sm:text-sm text-gray-500">
              Supported formats: EXE, DLL, PDF, DOC, ZIP, JS, HTML, etc. (Max 50MB)
            </p>
          </div>
        )}
      </div>

      {/* Selected Files */}
      {files.length > 0 && (
        <div className="space-y-4">
          <h3 className="text-lg font-semibold">Selected File</h3>
          {files.map((file, index) => (
            <div key={index} className="flex flex-col sm:flex-row items-start sm:items-center justify-between p-4 bg-gray-50 rounded-lg space-y-3 sm:space-y-0">
              <div className="flex items-center space-x-3 w-full sm:w-auto">
                <File className="w-8 h-8 text-blue-500 flex-shrink-0" />
                <div className="min-w-0 flex-1">
                  <p className="font-medium truncate">{file.name}</p>
                  <p className="text-sm text-gray-500">
                    {(file.size / 1024 / 1024).toFixed(2)} MB
                  </p>
                </div>
              </div>
              <Button
                variant="ghost"
                size="sm"
                onClick={() => removeFile(index)}
                className="text-red-500 hover:text-red-700 w-full sm:w-auto"
              >
                <X className="w-4 h-4 mr-2" />
                Remove
              </Button>
            </div>
          ))}
          
          <Button 
            onClick={scanFiles} 
            disabled={isScanning}
            className="w-full sm:w-auto"
          >
            {isScanning ? (
              <>
                <Shield className="w-4 h-4 mr-2 animate-pulse" />
                Scanning...
              </>
            ) : (
              <>
                <Shield className="w-4 h-4 mr-2" />
                Start Scan
              </>
            )}
          </Button>
        </div>
      )}

      {/* Scan Results */}
      {scanResults.length > 0 && (
        <div className="space-y-4">
          <h3 className="text-lg font-semibold">Scan Results</h3>
          {scanResults.map((result) => (
            <div key={result.id} className="border rounded-lg p-4 sm:p-6 space-y-4">
              {/* File Info */}
              <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between space-y-3 sm:space-y-0">
                <div className="flex items-center space-x-3">
                  {getStatusIcon(result.status)}
                  <div>
                    <h4 className="font-medium">{result.fileName}</h4>
                    <p className="text-sm text-gray-500">
                      {(result.fileSize / 1024 / 1024).toFixed(2)} MB • {result.fileType}
                    </p>
                  </div>
                </div>
                {result.hash && (
                  <div className="text-xs sm:text-sm text-gray-500 font-mono">
                    SHA256: {result.hash.substring(0, 12)}...
                  </div>
                )}
              </div>

              {/* Progress */}
              {result.status === 'scanning' && (
                <Progress value={75} className="w-full" />
              )}

              {/* Engine Results */}
              <div className="space-y-3">
                <h5 className="font-medium">Engine Results</h5>
                <div className="space-y-2">
                  {result.results.map((engineResult, index) => (
                    <div key={index} className="flex flex-col sm:flex-row items-start sm:items-center justify-between p-3 bg-gray-50 rounded space-y-2 sm:space-y-0">
                      <div className="flex items-center space-x-3">
                        <span className="font-medium text-sm sm:text-base">{engineResult.engine}</span>
                        {getResultBadge(engineResult.result)}
                      </div>
                      <div className="text-right w-full sm:w-auto">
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
              </div>

              {/* Overall Status */}
              {result.status === 'completed' && (
                <Alert>
                  <Shield className="h-4 w-4" />
                  <AlertDescription>
                    Scan completed successfully. File is {result.results.some(r => r.result === 'MALICIOUS') ? 'potentially malicious' : 'clean'}.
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