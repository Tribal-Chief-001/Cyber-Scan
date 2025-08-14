#!/usr/bin/env python3
"""
Comprehensive test script for CyberScan application
Tests all API endpoints and functionality
"""

import requests
import json
import time
import os
from pathlib import Path

BASE_URL = "http://localhost:3000"

def test_health():
    """Test health endpoint"""
    print("🔍 Testing health endpoint...")
    try:
        response = requests.get(f"{BASE_URL}/api/health")
        if response.status_code == 200:
            print("✅ Health endpoint working")
            return True
        else:
            print(f"❌ Health endpoint failed: {response.status_code}")
            return False
    except Exception as e:
        print(f"❌ Health endpoint error: {e}")
        return False

def test_file_scan():
    """Test file scanning endpoint"""
    print("🔍 Testing file scanning...")
    try:
        # Create a test file
        test_file = "/tmp/test_scan.txt"
        with open(test_file, "w") as f:
            f.write("This is a test file for scanning")
        
        # Upload file
        with open(test_file, "rb") as f:
            files = {"file": f}
            response = requests.post(f"{BASE_URL}/api/scan/file", files=files)
        
        if response.status_code == 200:
            result = response.json()
            print("✅ File scanning working")
            print(f"   - Scan ID: {result.get('scanId')}")
            print(f"   - File: {result.get('fileName')}")
            print(f"   - Hash: {result.get('hash', '')[:16]}...")
            print(f"   - Status: {result.get('status')}")
            print(f"   - Engines: {len(result.get('results', []))}")
            return True
        else:
            print(f"❌ File scanning failed: {response.status_code}")
            return False
    except Exception as e:
        print(f"❌ File scanning error: {e}")
        return False

def test_url_scan():
    """Test URL scanning endpoint"""
    print("🔍 Testing URL scanning...")
    try:
        data = {"url": "https://example.com"}
        response = requests.post(f"{BASE_URL}/api/scan/url", json=data)
        
        if response.status_code == 200:
            result = response.json()
            print("✅ URL scanning working")
            print(f"   - Scan ID: {result.get('scanId')}")
            print(f"   - URL: {result.get('url')}")
            print(f"   - Status: {result.get('status')}")
            print(f"   - Reputation: {result.get('reputationScore')}/100")
            print(f"   - Engines: {len(result.get('results', []))}")
            return True
        else:
            print(f"❌ URL scanning failed: {response.status_code}")
            return False
    except Exception as e:
        print(f"❌ URL scanning error: {e}")
        return False

def test_hash_lookup():
    """Test hash lookup endpoint"""
    print("🔍 Testing hash lookup...")
    try:
        # Test with known malicious hash (EICAR test file)
        data = {
            "hash": "44d88612fea8a8f36de82e1278abb02f",
            "hashType": "MD5"
        }
        response = requests.post(f"{BASE_URL}/api/scan/hash", json=data)
        
        if response.status_code == 200:
            result = response.json()
            print("✅ Hash lookup working")
            print(f"   - Lookup ID: {result.get('lookupId')}")
            print(f"   - Hash: {result.get('hash')}")
            print(f"   - Status: {result.get('status')}")
            print(f"   - Malicious: {result.get('isMalicious')}")
            print(f"   - Detection: {result.get('detectionRate')}/{result.get('totalEngines')}")
            print(f"   - Engines: {len(result.get('results', []))}")
            return True
        else:
            print(f"❌ Hash lookup failed: {response.status_code}")
            return False
    except Exception as e:
        print(f"❌ Hash lookup error: {e}")
        return False

def test_frontend():
    """Test frontend loading"""
    print("🔍 Testing frontend...")
    try:
        response = requests.get(BASE_URL)
        if response.status_code == 200:
            content = response.text
            if "CyberScan" in content and "File Scanner" in content:
                print("✅ Frontend loading correctly")
                return True
            else:
                print("❌ Frontend content missing")
                return False
        else:
            print(f"❌ Frontend failed: {response.status_code}")
            return False
    except Exception as e:
        print(f"❌ Frontend error: {e}")
        return False

def main():
    """Run all tests"""
    print("🚀 Starting CyberScan Application Tests")
    print("=" * 50)
    
    tests = [
        ("Health Check", test_health),
        ("Frontend", test_frontend),
        ("File Scanning", test_file_scan),
        ("URL Scanning", test_url_scan),
        ("Hash Lookup", test_hash_lookup),
    ]
    
    results = []
    for test_name, test_func in tests:
        print(f"\n📋 Running: {test_name}")
        result = test_func()
        results.append((test_name, result))
        time.sleep(1)  # Small delay between tests
    
    print("\n" + "=" * 50)
    print("📊 Test Results Summary:")
    print("=" * 50)
    
    passed = 0
    total = len(results)
    
    for test_name, result in results:
        status = "✅ PASS" if result else "❌ FAIL"
        print(f"{status} {test_name}")
        if result:
            passed += 1
    
    print("=" * 50)
    print(f"🎯 Overall: {passed}/{total} tests passed")
    
    if passed == total:
        print("🎉 All tests passed! CyberScan is working correctly!")
        return 0
    else:
        print("⚠️  Some tests failed. Please check the application.")
        return 1

if __name__ == "__main__":
    exit(main())