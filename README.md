

A modern, production-ready web application scaffold powered by cutting-edge technologies, designed to accelerate your development with AI-powered coding assistance.

## ✨ Technology Stack

This scaffold provides a robust foundation built with:

### 🎯 Core Framework
- **⚡ Next.js 15** - The React framework for production with App Router
- **📘 TypeScript 5** - Type-safe JavaScript for better developer experience
- **🎨 Tailwind CSS 4** - Utility-first CSS framework for rapid UI development

### 🧩 UI Components & Styling
- **🧩 shadcn/ui** - High-quality, accessible components built on Radix UI
- **🎯 Lucide React** - Beautiful & consistent icon library
- **🌈 Framer Motion** - Production-ready motion library for React
- **🎨 Next Themes** - Perfect dark mode in 2 lines of code

### 📋 Forms & Validation
- **🎣 React Hook Form** - Performant forms with easy validation
- **✅ Zod** - TypeScript-first schema validation

### 🔄 State Management & Data Fetching
- **🐻 Zustand** - Simple, scalable state management
- **🔄 TanStack Query** - Powerful data synchronization for React
- **🌐 Axios** - Promise-based HTTP client

### 🗄️ Database & Backend
- **🗄️ Prisma** - Next-generation Node.js and TypeScript ORM
- **🔐 NextAuth.js** - Complete open-source authentication solution

### 🎨 Advanced UI Features
- **📊 TanStack Table** - Headless UI for building tables and datagrids
- **🖱️ DND Kit** - Modern drag and drop toolkit for React
- **📊 Recharts** - Redefined chart library built with React and D3
- **🖼️ Sharp** - High performance image processing

### 🌍 Internationalization & Utilities
- **🌍 Next Intl** - Internationalization library for Next.js
- **📅 Date-fns** - Modern JavaScript date utility library
- **🪝 ReactUse** - Collection of essential React hooks for modern development

## 🎯 Why This Scaffold?

- **🏎️ Fast Development** - Pre-configured tooling and best practices
- **🎨 Beautiful UI** - Complete shadcn/ui component library with advanced interactions
- **🔒 Type Safety** - Full TypeScript configuration with Zod validation
- **📱 Responsive** - Mobile-first design principles with smooth animations
- **🗄️ Database Ready** - Prisma ORM configured for rapid backend development
- **🔐 Auth Included** - NextAuth.js for secure authentication flows
- **📊 Data Visualization** - Charts, tables, and drag-and-drop functionality
- **🌍 i18n Ready** - Multi-language support with Next Intl
- **🚀 Production Ready** - Optimized build and deployment settings
- **🤖 AI-Friendly** - Structured codebase perfect for AI assistance

## 🚀 Quick Start

```bash
# Install dependencies
npm install

# Start development server
npm run dev

# Build for production
npm run build

# Start production server
npm start
```

Open [http://localhost:3000](http://localhost:3000) to see your application running.

## 🤖 Powered by Z.ai

This scaffold is optimized for use with [Z.ai](https://chat.z.ai) - your AI assistant for:

- **💻 Code Generation** - Generate components, pages, and features instantly
- **🎨 UI Development** - Create beautiful interfaces with AI assistance  
- **🔧 Bug Fixing** - Identify and resolve issues with intelligent suggestions
- **📝 Documentation** - Auto-generate comprehensive documentation
- **🚀 Optimization** - Performance improvements and best practices

Ready to build something amazing? Start chatting with Z.ai at [chat.z.ai](https://chat.z.ai) and experience the future of AI-powered development!

## 📁 Project Structure

```
src/
├── app/                 # Next.js App Router pages
├── components/          # Reusable React components
│   └── ui/             # shadcn/ui components
├── hooks/              # Custom React hooks
└── lib/                # Utility functions and configurations
```

## 🎨 Available Features & Components

This scaffold includes a comprehensive set of modern web development tools:

### 🧩 UI Components (shadcn/ui)
- **Layout**: Card, Separator, Aspect Ratio, Resizable Panels
- **Forms**: Input, Textarea, Select, Checkbox, Radio Group, Switch
- **Feedback**: Alert, Toast (Sonner), Progress, Skeleton
- **Navigation**: Breadcrumb, Menubar, Navigation Menu, Pagination
- **Overlay**: Dialog, Sheet, Popover, Tooltip, Hover Card
- **Data Display**: Badge, Avatar, Calendar

### 📊 Advanced Data Features
- **Tables**: Powerful data tables with sorting, filtering, pagination (TanStack Table)
- **Charts**: Beautiful visualizations with Recharts
- **Forms**: Type-safe forms with React Hook Form + Zod validation

### 🎨 Interactive Features
- **Animations**: Smooth micro-interactions with Framer Motion
- **Drag & Drop**: Modern drag-and-drop functionality with DND Kit
- **Theme Switching**: Built-in dark/light mode support

### 🔐 Backend Integration
- **Authentication**: Ready-to-use auth flows with NextAuth.js
- **Database**: Type-safe database operations with Prisma
- **API Client**: HTTP requests with Axios + TanStack Query
- **State Management**: Simple and scalable with Zustand

### 🌍 Production Features
- **Internationalization**: Multi-language support with Next Intl
- **Image Optimization**: Automatic image processing with Sharp
- **Type Safety**: End-to-end TypeScript with Zod validation
- **Essential Hooks**: 100+ useful React hooks with ReactUse for common patterns

## 🛡️ Cybersecurity Scanning Features

This application includes a comprehensive cybersecurity scanning platform with multi-engine threat detection capabilities:

### 🔍 Scanning Capabilities
- **File Scanning**: Upload and scan files for malware using multiple engines
- **URL Scanning**: Check URLs for malicious content and phishing threats
- **Hash Scanning**: Verify file integrity and check known malicious hashes

### 🚀 Integrated Security APIs
The system integrates with multiple industry-leading cybersecurity APIs:

#### Google Safe Browsing API v4
- **Purpose**: URL threat detection and phishing protection
- **Features**: Unlimited free URL scanning, real-time threat intelligence
- **Get API Key**: [Google Safe Browsing Console](https://developers.google.com/safe-browsing/v4/get-started)

#### OPSWAT MetaDefender Cloud API
- **Purpose**: Multi-engine file and hash scanning
- **Features**: 40+ antivirus engines, detailed threat reports
- **Get API Key**: [OPSWAT MetaDefender](https://metadefender.opswat.com/)

#### Hybrid Analysis API (Falcon Sandbox)
- **Purpose**: Behavioral malware analysis and sandboxing
- **Features**: Dynamic analysis, threat intelligence, behavioral reports
- **Get API Key**: [Hybrid Analysis](https://hybrid-analysis.com/)

#### VirusTotal Public API v3
- **Purpose**: Comprehensive threat intelligence backup
- **Features**: 70+ antivirus engines, community-driven threat data
- **Get API Key**: [VirusTotal API Console](https://www.virustotal.com/gui/my-apikey)

### 📋 API Setup Guide

1. **Get Your API Keys**:
   - Visit each provider's website listed above
   - Sign up for a free account
   - Generate API keys for each service

2. **Configure Environment Variables**:
   ```bash
   # Copy the template
   cp .env.local.example .env.local
   
   # Edit .env.local with your actual API keys:
   GOOGLE_SAFE_BROWSING_API_KEY=your_actual_key_here
   OPSWAT_METADEFENDER_API_KEY=your_actual_key_here
   HYBRID_ANALYSIS_API_KEY=your_actual_key_here
   VIRUSTOTAL_API_KEY=your_actual_key_here
   ```

3. **Restart Development Server**:
   ```bash
   # Stop the server if running (Ctrl+C)
   # Start again with new environment variables
   npm run dev
   ```

### 🎯 How to Use

1. **File Scanning**:
   - Click on "File Scanner" tab
   - Upload a file (max 50MB)
   - View detailed scan results from multiple engines

2. **URL Scanning**:
   - Click on "URL Scanner" tab
   - Enter a URL to check
   - Get comprehensive threat assessment

3. **Hash Scanning**:
   - Click on "Hash Scanner" tab
   - Enter MD5, SHA1, or SHA256 hash
   - Check against known threat databases

### 🔧 Rate Limiting & Security
- Built-in rate limiting to prevent API abuse
- Secure file handling with automatic cleanup
- Input validation and sanitization
- Comprehensive error handling

## 🤝 Get Started with Z.ai

1. **Clone this scaffold** to jumpstart your project
2. **Visit [chat.z.ai](https://chat.z.ai)** to access your AI coding assistant
3. **Start building** with intelligent code generation and assistance
4. **Deploy with confidence** using the production-ready setup

---

Built with ❤️ Xandred 🚀
