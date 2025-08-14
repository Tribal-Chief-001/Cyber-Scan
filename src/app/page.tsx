"use client";

import { useState } from "react";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Shield, FileText, Link, Hash, Menu, X } from "lucide-react";
import FileScanner from "@/components/scanners/FileScanner";
import UrlScanner from "@/components/scanners/UrlScanner";
import HashScanner from "@/components/scanners/HashScanner";
import { Button } from "@/components/ui/button";

export default function Home() {
  const [isMenuOpen, setIsMenuOpen] = useState(false);

  return (
    <div className="min-h-screen bg-background">
      {/* Header */}
      <header className="border-b sticky top-0 z-50 bg-background/95 backdrop-blur supports-[backdrop-filter]:bg-background/60">
        <div className="container mx-auto px-4 py-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center space-x-3">
              <div className="relative w-8 h-8 sm:w-10 sm:h-10">
                <img
                  src="/logo.svg"
                  alt="CyberScan Logo"
                  className="w-full h-full object-contain"
                />
              </div>
              <div>
                <h1 className="text-xl sm:text-2xl font-bold text-foreground">CyberScan</h1>
                <p className="text-xs sm:text-sm text-muted-foreground hidden sm:block">
                  Advanced Threat Detection Platform
                </p>
              </div>
            </div>
            
            {/* Desktop Security Badge */}
            <div className="hidden sm:flex items-center space-x-2">
              <Shield className="w-5 h-5 text-primary" />
              <span className="text-sm font-medium">Secure Scanning</span>
            </div>

            {/* Mobile Menu Button */}
            <Button
              variant="ghost"
              size="sm"
              className="sm:hidden"
              onClick={() => setIsMenuOpen(!isMenuOpen)}
            >
              {isMenuOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
            </Button>
          </div>

          {/* Mobile Menu */}
          {isMenuOpen && (
            <div className="sm:hidden mt-4 pb-4 border-t pt-4">
              <div className="flex items-center justify-center space-x-2">
                <Shield className="w-5 h-5 text-primary" />
                <span className="text-sm font-medium">Secure Scanning</span>
              </div>
            </div>
          )}
        </div>
      </header>

      {/* Main Content */}
      <main className="container mx-auto px-4 py-6 sm:py-8">
        <div className="max-w-4xl mx-auto">
          {/* Hero Section */}
          <div className="text-center mb-6 sm:mb-8">
            <h2 className="text-2xl sm:text-3xl font-bold mb-3 sm:mb-4">
              Scan Files, URLs & Hashes for Threats
            </h2>
            <p className="text-base sm:text-lg text-muted-foreground max-w-2xl mx-auto leading-relaxed">
              Protect your digital assets with our multi-engine scanning platform. 
              Detect malware, phishing attempts, and security vulnerabilities in real-time.
            </p>
          </div>

          {/* Scanner Tabs */}
          <Tabs defaultValue="file" className="w-full">
            <TabsList className="grid w-full grid-cols-3 mb-6 sm:mb-8 h-auto p-1 bg-muted">
              <TabsTrigger 
                value="file" 
                className="flex flex-col sm:flex-row items-center space-x-0 sm:space-x-2 space-y-1 sm:space-y-0 py-3 px-2 sm:px-4 text-xs sm:text-sm"
              >
                <FileText className="w-4 h-4" />
                <span className="hidden sm:inline">File Scan</span>
                <span className="sm:hidden">File</span>
              </TabsTrigger>
              <TabsTrigger 
                value="url" 
                className="flex flex-col sm:flex-row items-center space-x-0 sm:space-x-2 space-y-1 sm:space-y-0 py-3 px-2 sm:px-4 text-xs sm:text-sm"
              >
                <Link className="w-4 h-4" />
                <span className="hidden sm:inline">URL Scan</span>
                <span className="sm:hidden">URL</span>
              </TabsTrigger>
              <TabsTrigger 
                value="hash" 
                className="flex flex-col sm:flex-row items-center space-x-0 sm:space-x-2 space-y-1 sm:space-y-0 py-3 px-2 sm:px-4 text-xs sm:text-sm"
              >
                <Hash className="w-4 h-4" />
                <span className="hidden sm:inline">Hash Lookup</span>
                <span className="sm:hidden">Hash</span>
              </TabsTrigger>
            </TabsList>

            <TabsContent value="file">
              <Card className="border-0 sm:border shadow-none sm:shadow-sm">
                <CardHeader className="pb-4 sm:pb-6">
                  <CardTitle className="flex flex-col sm:flex-row items-start sm:items-center space-y-2 sm:space-y-0 sm:space-x-3 text-xl sm:text-2xl">
                    <FileText className="w-6 h-6 text-primary" />
                    <span>File Scanner</span>
                  </CardTitle>
                  <CardDescription className="text-sm sm:text-base leading-relaxed">
                    Upload files to scan for malware, viruses, and security threats using multiple antivirus engines.
                  </CardDescription>
                </CardHeader>
                <CardContent className="pt-0">
                  <FileScanner />
                </CardContent>
              </Card>
            </TabsContent>

            <TabsContent value="url">
              <Card className="border-0 sm:border shadow-none sm:shadow-sm">
                <CardHeader className="pb-4 sm:pb-6">
                  <CardTitle className="flex flex-col sm:flex-row items-start sm:items-center space-y-2 sm:space-y-0 sm:space-x-3 text-xl sm:text-2xl">
                    <Link className="w-6 h-6 text-primary" />
                    <span>URL Scanner</span>
                  </CardTitle>
                  <CardDescription className="text-sm sm:text-base leading-relaxed">
                    Check URLs for phishing attempts, malware distribution, and other security threats.
                  </CardDescription>
                </CardHeader>
                <CardContent className="pt-0">
                  <UrlScanner />
                </CardContent>
              </Card>
            </TabsContent>

            <TabsContent value="hash">
              <Card className="border-0 sm:border shadow-none sm:shadow-sm">
                <CardHeader className="pb-4 sm:pb-6">
                  <CardTitle className="flex flex-col sm:flex-row items-start sm:items-center space-y-2 sm:space-y-0 sm:space-x-3 text-xl sm:text-2xl">
                    <Hash className="w-6 h-6 text-primary" />
                    <span>Hash Lookup</span>
                  </CardTitle>
                  <CardDescription className="text-sm sm:text-base leading-relaxed">
                    Search for known threats by MD5, SHA1, or SHA256 hash values.
                  </CardDescription>
                </CardHeader>
                <CardContent className="pt-0">
                  <HashScanner />
                </CardContent>
              </Card>
            </TabsContent>
          </Tabs>
        </div>
      </main>

      {/* Footer */}
      <footer className="border-t mt-12 sm:mt-16">
        <div className="container mx-auto px-4 py-6 sm:py-8">
          <div className="flex flex-col sm:flex-row items-center justify-between space-y-4 sm:space-y-0">
            <div className="flex items-center space-x-2">
              <Shield className="w-5 h-5 text-primary" />
              <span className="text-sm font-medium">CyberScan Security Platform</span>
            </div>
            <div className="text-xs sm:text-sm text-muted-foreground text-center sm:text-right">
              <p>Protect your digital assets with advanced threat detection</p>
              <p className="mt-1">© 2024 CyberScan. All rights reserved.</p>
            </div>
          </div>
        </div>
      </footer>
    </div>
  );
}