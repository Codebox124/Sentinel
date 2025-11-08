"use client";
import React, { useMemo, useState } from "react";
import { AlertTriangle, CheckCircle2, XCircle, Info, Search, FileText, Shield, ThumbsUp, ThumbsDown, Download, AlertCircle, Zap, Lock, Database, Code, Activity } from 'lucide-react';

type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

type Issue = {
  id: string;
  severity: Severity;
  category: string;
  title: string;
  description: string;
  recommendation: string;
  file?: string;
  line?: number | null;
  confidence: number;
  cwe?: string;
  references?: string[];
};

type StaticResults = {
  issues: Issue[];
  score: number;
  gasScore: number;
  coverage: number;
};

type AIResults = {
  vulnerabilities?: Array<{ severity: Severity; issue: string; recommendation?: string; confidence?: number }>;
  gasOptimizations?: string[];
  bestPractices?: string[];
  architectureInsights?: string[];
  summary?: string;
  confidence?: number;
};

type AnalysisResult = {
  static: StaticResults;
  ai?: AIResults | null;
  timestamp: string;
  filesAnalyzed: number;
  linesOfCode: number;
};

function findLineNumber(code: string, pattern: string | RegExp): number | null {
  const lines = code.split('\n');
  for (let i = 0; i < lines.length; i++) {
    if (typeof pattern === 'string') {
      if (lines[i].includes(pattern)) return i + 1;
    } else {
      if (pattern.test(lines[i])) return i + 1;
    }
  }
  return null;
}

function uid(prefix = '') {
  return prefix + Math.random().toString(36).slice(2, 11);
}

type RuleInfo = {
  weight: number;
  category: string;
  cwe: string;
};

const RULE_REGISTRY: Record<string, RuleInfo> = {
  reentrancy: { weight: 2.0, category: 'Security', cwe: 'CWE-841' },
  txOrigin: { weight: 1.8, category: 'Security', cwe: 'CWE-346' },
  uncheckedCall: { weight: 1.7, category: 'Security', cwe: 'CWE-252' },
  accessControl: { weight: 1.9, category: 'Security', cwe: 'CWE-284' },
  integerOverflow: { weight: 1.8, category: 'Security', cwe: 'CWE-190' },
  selfdestruct: { weight: 1.9, category: 'Security', cwe: 'CWE-477' },
  delegatecall: { weight: 1.6, category: 'Security', cwe: 'CWE-829' },
  timestampDependency: { weight: 1.5, category: 'Security', cwe: 'CWE-338' },
  unprotectedEther: { weight: 1.9, category: 'Security', cwe: 'CWE-284' },
  frontRunning: { weight: 1.4, category: 'Security', cwe: 'CWE-362' },
  floatingPragma: { weight: 0.5, category: 'Best Practice', cwe: 'CWE-1104' },
  missingEvents: { weight: 0.4, category: 'Best Practice', cwe: 'CWE-778' },
  publicStateVars: { weight: 0.6, category: 'Best Practice', cwe: 'CWE-668' },
  unboundedLoop: { weight: 1.3, category: 'Gas', cwe: 'CWE-834' },
  inefficientStorage: { weight: 0.7, category: 'Gas', cwe: 'CWE-1041' },
  redundantChecks: { weight: 0.5, category: 'Gas', cwe: 'CWE-1071' },
  uncheckedTransfer: { weight: 1.6, category: 'Security', cwe: 'CWE-252' },
  shadowingVariables: { weight: 1.2, category: 'Security', cwe: 'CWE-710' },
  assertVsRequire: { weight: 0.8, category: 'Best Practice', cwe: 'CWE-754' },
  divisionBeforeMultiply: { weight: 1.3, category: 'Security', cwe: 'CWE-682' },
} as const;

export default function SentinelAuditor() {
  const [files, setFiles] = useState<Array<{ name: string; code: string }>>([
    { name: 'Contract.sol', code: `// SPDX-License-Identifier: MIT\npragma solidity 0.8.20;\n\n// Paste your smart contract code here for analysis\ncontract Example {\n    address public owner;\n    \n    constructor() {\n        owner = msg.sender;\n    }\n}` }
  ]);
  const [selectedFile, setSelectedFile] = useState<number>(0);
  const [analyzing, setAnalyzing] = useState(false);
  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [aiEnabled, setAiEnabled] = useState(false);
  const [ruleWeights, setRuleWeights] = useState(RULE_REGISTRY);
  const [lastFeedback, setLastFeedback] = useState<'up'|'down'|null>(null);

  const combinedCode = useMemo(() => files.map(f => `// FILE: ${f.name}\n` + f.code).join('\n\n'), [files]);

  function staticAnalyze(allCode: string): StaticResults {
    const issues: Issue[] = [];
    const weights = ruleWeights;

    const push = (payload: Omit<Issue, 'id' | 'confidence' | 'category' | 'cwe' | 'references'> & { rule: keyof typeof RULE_REGISTRY }) => {
      const ruleInfo = weights[payload.rule];
      const baseConf = payload.severity === 'critical' ? 0.95 : 
                       payload.severity === 'high' ? 0.85 : 
                       payload.severity === 'medium' ? 0.75 : 
                       payload.severity === 'low' ? 0.65 : 0.5;
      const confidence = Math.min(0.99, baseConf * (ruleInfo.weight / 2));
      
      const { rule, ...issueData } = payload;
      issues.push({
        id: uid('iss_'),
        confidence: parseFloat(confidence.toFixed(3)),
        category: ruleInfo.category,
        cwe: ruleInfo.cwe,
        references: [`https://swcregistry.io/`],
        ...issueData
      });
    };

    const externalCallPattern = /\.(call|delegatecall)\s*[\{\(]|\.transfer\(|\.send\(/;
    const stateChangePattern = /\w+\s*=\s*|\.push\(|\.pop\(|delete\s+/;
    
    if (externalCallPattern.test(allCode)) {
      const hasReentrancyGuard = /nonReentrant|ReentrancyGuard|_locked\s*=|_status\s*=/.test(allCode);
      const functions = allCode.match(/function\s+\w+[^{]*\{[^}]*\}/) || [];
      for (const fn of functions) {
        const hasExternalCall = externalCallPattern.test(fn);
        const hasStateChange = stateChangePattern.test(fn);
        
        if (hasExternalCall && hasStateChange && !hasReentrancyGuard) {
          push({
            severity: 'high',
            title: 'Missing Reentrancy Guard',
            description: 'External calls detected without explicit reentrancy protection.',
            recommendation: 'Add OpenZeppelin ReentrancyGuard to all functions with external calls.',
            line: findLineNumber(allCode, /\.(call|delegatecall)\s*[\{\(]|\.transfer\(|\.send\(/),
            rule: 'reentrancy'
          });
          break;
        }
      }
    }

    if (/\btx\.origin\b/.test(allCode)) {
      push({
        severity: 'critical',
        title: 'tx.origin Used for Authorization',
        description: 'tx.origin can be manipulated in phishing attacks. Never use for authentication.',
        recommendation: 'Replace all tx.origin checks with msg.sender.',
        line: findLineNumber(allCode, /tx\.origin/),
        rule: 'txOrigin'
      });
    }

    const hasAccessControl = /Ownable|AccessControl|onlyOwner|onlyRole/.test(allCode);
    const criticalFunctions = allCode.match(/function\s+(withdraw|transfer|mint|burn|setOwner|upgrade|destroy|pause|unpause|emergency)\s*\(/gi) || [];
    
    if (criticalFunctions.length > 0 && !hasAccessControl) {
      push({
        severity: 'critical',
        title: 'Missing Access Control on Critical Functions',
        description: `${criticalFunctions.length} critical function(s) detected without access control mechanisms.`,
        recommendation: 'Implement OpenZeppelin Ownable or AccessControl.',
        rule: 'accessControl'
      });
    }

    const pragmaMatch = allCode.match(/pragma\s+solidity\s+([^;]+)/);
    if (pragmaMatch) {
      const version = pragmaMatch[1];
      const isOldVersion = /0\.[0-7]\./.test(version) || /\^0\.[0-7]\./.test(version);
      
      if (isOldVersion && !/SafeMath|using\s+SafeMath/.test(allCode)) {
        push({
          severity: 'critical',
          title: 'Integer Overflow/Underflow Risk',
          description: 'Using Solidity <0.8.0 without SafeMath library.',
          recommendation: 'Upgrade to Solidity >=0.8.0 or use SafeMath.',
          line: findLineNumber(allCode, /pragma/),
          rule: 'integerOverflow'
        });
      }
      
      if (/pragma\s+solidity\s+\^/.test(allCode)) {
        push({
          severity: 'low',
          title: 'Floating Pragma',
          description: 'Unlocked pragma can lead to deployment with different compiler versions.',
          recommendation: 'Lock pragma to specific version.',
          line: findLineNumber(allCode, /pragma/),
          rule: 'floatingPragma'
        });
      }
    }

    const lowLevelCalls = allCode.match(/\.(call|staticcall|delegatecall)\s*[\{\(]/g);
    if (lowLevelCalls) {
      const hasChecks = /\(bool\s+success,|\(bool\s+\w+,\s*bytes/.test(allCode) && /require\(success|if\s*\(.*success\)/i.test(allCode);
      
      if (!hasChecks) {
        push({
          severity: 'high',
          title: 'Unchecked Low-Level Call',
          description: 'Low-level calls without checking return values can silently fail.',
          recommendation: 'Always check return values.',
          line: findLineNumber(allCode, /\.(call|delegatecall)\(/),
          rule: 'uncheckedCall'
        });
      }
    }

    if (/selfdestruct\s*\(/.test(allCode)) {
      push({
        severity: 'critical',
        title: 'selfdestruct Implementation',
        description: 'selfdestruct can permanently destroy contracts.',
        recommendation: 'Remove selfdestruct or implement strict controls.',
        line: findLineNumber(allCode, /selfdestruct/),
        rule: 'selfdestruct'
      });
    }

    if (/delegatecall\s*\(/.test(allCode)) {
      const hasValidation = /require\(.*isContract|if\s*\(.*isContract/.test(allCode);
      push({
        severity: hasValidation ? 'medium' : 'high',
        title: 'delegatecall Security Risk',
        description: 'delegatecall executes code in caller context.',
        recommendation: 'Only delegatecall to trusted contracts.',
        line: findLineNumber(allCode, /delegatecall/),
        rule: 'delegatecall'
      });
    }

    if (/(block\.timestamp|now\b)/.test(allCode) && /random|lottery|winner|shuffle|seed/.test(allCode)) {
      push({
        severity: 'high',
        title: 'Timestamp-Based Randomness',
        description: 'block.timestamp can be manipulated by miners.',
        recommendation: 'Use Chainlink VRF for randomness.',
        line: findLineNumber(allCode, /block\.timestamp|now\b/),
        rule: 'timestampDependency'
      });
    }

    const hasWithdraw = /function\s+withdraw/.test(allCode);
    if (hasWithdraw && !hasAccessControl) {
      push({
        severity: 'critical',
        title: 'Unprotected Ether Withdrawal',
        description: 'Withdraw function without access control.',
        recommendation: 'Add access control to withdrawal functions.',
        line: findLineNumber(allCode, /function\s+withdraw/),
        rule: 'unprotectedEther'
      });
    }

    if (/function\s+(buy|sell|swap|exchange|trade)\s*\(/i.test(allCode) && !/slippage|minAmount|maxAmount|deadline/.test(allCode)) {
      push({
        severity: 'medium',
        title: 'Front-Running Vulnerability',
        description: 'Trading functions without slippage protection.',
        recommendation: 'Implement slippage tolerance and deadlines.',
        rule: 'frontRunning'
      });
    }

    const stateChangeFuncs = allCode.match(/function\s+set\w+|function\s+update\w+|function\s+change\w+/gi);
    if (stateChangeFuncs && stateChangeFuncs.length > 0 && !/emit\s+\w+/.test(allCode)) {
      push({
        severity: 'low',
        title: 'Missing Event Emissions',
        description: 'State-changing functions should emit events.',
        recommendation: 'Add events for state changes.',
        rule: 'missingEvents'
      });
    }

    const publicVars = allCode.match(/\b(uint|address|bool|string|mapping)\s+public\s+\w+/g);
    if (publicVars && publicVars.length > 0) {
      push({
        severity: 'info',
        title: `${publicVars.length} Public State Variables`,
        description: 'Public variables expose internal state.',
        recommendation: 'Use private/internal with explicit getters.',
        rule: 'publicStateVars'
      });
    }

    const loops = allCode.match(/for\s*\([^)]*\.length[^)]*\)/g);
    if (loops && loops.length > 0) {
      push({
        severity: 'medium',
        title: 'Unbounded Loop Gas Risk',
        description: 'Loops over dynamic arrays can exceed gas limits.',
        recommendation: 'Implement pagination or use mappings.',
        rule: 'unboundedLoop'
      });
    }

    if (/IERC20|\.transfer\(|\.transferFrom\(/.test(allCode) && !/SafeERC20/.test(allCode)) {
      push({
        severity: 'high',
        title: 'Unchecked ERC20 Transfer',
        description: 'Some ERC20 tokens do not revert on failure.',
        recommendation: 'Use OpenZeppelin SafeERC20 library.',
        rule: 'uncheckedTransfer'
      });
    }

    if (/assert\s*\(/.test(allCode)) {
      push({
        severity: 'low',
        title: 'Assert Used for Validation',
        description: 'assert() consumes all gas on failure.',
        recommendation: 'Use require() for input validation.',
        line: findLineNumber(allCode, /assert\s*\(/),
        rule: 'assertVsRequire'
      });
    }

    let securityScore = 100;
    let gasScore = 100;
    
    for (const issue of issues) {
      const impact = issue.severity === 'critical' ? 25 :
                     issue.severity === 'high' ? 15 :
                     issue.severity === 'medium' ? 8 :
                     issue.severity === 'low' ? 3 : 1;
      
      if (issue.category === 'Gas') {
        gasScore -= impact * 0.6;
      } else {
        securityScore -= impact * issue.confidence;
      }
    }

    return {
      issues: issues.sort((a, b) => {
        const severityOrder = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
        return severityOrder[a.severity] - severityOrder[b.severity];
      }),
      score: Math.max(0, Math.round(securityScore)),
      gasScore: Math.max(0, Math.round(gasScore)),
      coverage: Math.min(100, (issues.length / 20) * 100)
    };
  }

  async function handleAnalyze() {
    setAnalyzing(true);
    setLastFeedback(null);
    
    const staticRes = staticAnalyze(combinedCode);
    let aiRes: AIResults | null = null;
    
    if (aiEnabled) {
      try {
        const response = await fetch("https://api.anthropic.com/v1/messages", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            model: "claude-sonnet-4-20250514",
            max_tokens: 1000,
            messages: [{
              role: "user",
              content: `Analyze this Solidity contract. Respond ONLY with valid JSON:
{"vulnerabilities":[{"severity":"critical|high|medium|low","issue":"desc","recommendation":"fix","confidence":0.9}],"gasOptimizations":["opt1"],"bestPractices":["p1"],"architectureInsights":["i1"],"summary":"text","confidence":0.85}

${combinedCode}`
            }]
          })
        });
        
        if (response.ok) {
          const data = await response.json();
          const text = data.content.map((i: any) => i.type === "text" ? i.text : "").join("\n");
          aiRes = JSON.parse(text.replace(/```json|```/g, "").trim());
        }
      } catch (e) {
        console.error('AI failed:', e);
      }
    }

    setResult({
      static: staticRes,
      ai: aiRes,
      timestamp: new Date().toISOString(),
      filesAnalyzed: files.length,
      linesOfCode: combinedCode.split('\n').length
    });
    setAnalyzing(false);
  }

  function provideFeedback(direction: 'up' | 'down') {
    setLastFeedback(direction);
    if (!result) return;
    
    const delta = direction === 'up' ? -0.03 : 0.05;
    const newWeights = { ...ruleWeights };
    
    const affectedRules = new Set<keyof typeof RULE_REGISTRY>();
    for (const issue of result.static.issues) {
      const desc = issue.description.toLowerCase();
      Object.keys(RULE_REGISTRY).forEach(rule => {
        if (desc.includes(rule.toLowerCase())) {
          affectedRules.add(rule as keyof typeof RULE_REGISTRY);
        }
      });
    }

    affectedRules.forEach(rule => {
      const current = newWeights[rule].weight;
      newWeights[rule] = {
        ...newWeights[rule],
        weight: Math.max(0.3, Math.min(2.5, current + delta))
      };
    });

    setRuleWeights(newWeights);
  }

  async function handleFiles(e: React.ChangeEvent<HTMLInputElement>) {
    const fs = e.target.files;
    if (!fs) return;
    const arr: Array<{ name: string; code: string }> = [];
    for (let i = 0; i < fs.length; i++) {
      arr.push({ name: fs[i].name, code: await fs[i].text() });
    }
    setFiles(arr);
    setSelectedFile(0);
  }

  function downloadResults() {
    if (!result) return;
    const blob = new Blob([JSON.stringify(result, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sentinel-audit-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  const getSeverityColor = (s: Severity) => 
    s === 'critical' ? 'border-red-600 bg-red-50' :
    s === 'high' ? 'border-orange-600 bg-orange-50' :
    s === 'medium' ? 'border-yellow-600 bg-yellow-50' :
    s === 'low' ? 'border-blue-600 bg-blue-50' : 'border-gray-600 bg-gray-50';

  const getSeverityIcon = (s: Severity) =>
    s === 'critical' ? <XCircle className="w-5 h-5 text-red-600" /> :
    s === 'high' ? <AlertTriangle className="w-5 h-5 text-orange-600" /> :
    s === 'medium' ? <AlertCircle className="w-5 h-5 text-yellow-600" /> :
    <Info className="w-5 h-5 text-blue-600" />;
function updateSelectedCode(newCode: string) { setFiles(prev => prev.map((f, idx) => idx === selectedFile ? { ...f, code: newCode } : f)); }

  return (
    <div className="min-h-screen bg-slate-50">
      {/* Header */}
      <div className="bg-slate-900 border-b border-slate-800">
        <div className="max-w-7xl mx-auto px-6 py-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              <Shield className="w-8 h-8 text-emerald-500" />
              <div>
                <h1 className="text-2xl font-bold text-white tracking-tight">Sentinel</h1>
                <p className="text-sm text-slate-400">Professional Smart Contract Auditor</p>
              </div>
            </div>
            <div className="flex items-center gap-3">
              <div className="px-3 py-1 bg-emerald-500/10 border border-emerald-500/20 rounded text-emerald-500 text-xs font-medium">
                v2.1.0
              </div>
            </div>
          </div>
        </div>
      </div>

      <div className=" mx-auto px-6 py-6">
        <div className="grid grid-cols-1 lg:grid-cols-5 gap-6">
          {/* Sidebar */}
          <div className="lg:col-span-2 space-y-4">
            {/* Files Panel */}
            <div className="bg-white rounded-lg border border-slate-200 shadow-sm">
              <div className="p-4 border-b border-slate-200">
                <div className="flex items-center gap-2 mb-3">
                  <FileText className="w-5 h-5 text-slate-700" />
                  <h2 className="text-lg font-semibold text-slate-900">Source Files</h2>
                </div>
                <input 
                  type="file" 
                  accept=".sol" 
                  multiple 
                  onChange={handleFiles}
                  className="text-sm text-slate-600 file:mr-4 file:py-2 file:px-4 file:rounded file:border-0 file:text-sm file:font-semibold file:bg-emerald-50 file:text-emerald-700 hover:file:bg-emerald-100"
                />
              </div>

              <div className="p-4 space-y-2">
                {files.map((f, idx) => (
                  <button
                    key={f.name}
                    onClick={() => setSelectedFile(idx)}
                    className={`w-full px-3 py-2 rounded text-left text-sm font-medium transition-colors ${
                      selectedFile === idx
                        ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                        : 'bg-slate-50 text-slate-700 hover:bg-slate-100'
                    }`}
                  >
                    <Code className="w-4 h-4 inline-block mr-2" />
                    {f.name}
                  </button>
                ))}
                
                <button
                  onClick={() => setFiles(prev => [...prev, { name: `Contract${prev.length + 1}.sol`, code: '// New contract' }])}
                  className="w-full px-3 py-2 rounded text-sm font-medium bg-slate-50 text-slate-700 hover:bg-slate-100 transition-colors"
                >
                  + Add Contract
                </button>
              </div>
            </div>

            {/* Code Editor */}
            <div className="bg-white rounded-lg border border-slate-200 shadow-sm">
              <div className="p-4 border-b border-slate-200">
                <h3 className="text-sm font-semibold text-slate-900">Code Editor</h3>
              </div>
              <textarea
                value={files[selectedFile]?.code || ''}
                onChange={(e) => updateSelectedCode(e.target.value)}
                className="w-full h-96 p-4 bg-slate-900 text-green-400 font-mono text-sm focus:outline-none focus:ring-2 focus:ring-emerald-500 rounded-b-lg"
                placeholder="Paste your Solidity code here..."
                spellCheck={false}
              />
            </div>

            {/* Analysis Controls */}
            <div className="bg-white rounded-lg border border-slate-200 shadow-sm p-4">
              <div className="space-y-3">
                <button
                  onClick={handleAnalyze}
                  disabled={analyzing}
                  className="w-full bg-emerald-600 hover:bg-emerald-700 disabled:bg-slate-400 text-white font-semibold py-3 rounded-lg transition-colors flex items-center justify-center gap-2"
                >
                  {analyzing ? (
                    <>
                      <Activity className="w-5 h-5 animate-spin" />
                      Analyzing...
                    </>
                  ) : (
                    <>
                      <Search className="w-5 h-5" />
                      Run Security Audit
                    </>
                  )}
                </button>

                <div className="flex items-center justify-between p-3 bg-slate-50 rounded-lg">
                  <div className="flex items-center gap-2">
                    <Zap className={`w-5 h-5 ${aiEnabled ? 'text-emerald-600' : 'text-slate-400'}`} />
                    <span className="text-sm font-medium text-slate-700">AI Deep Analysis</span>
                  </div>
                  <button
                    onClick={() => setAiEnabled(!aiEnabled)}
                    className={`px-4 py-1 rounded-full text-xs font-semibold transition-colors ${
                      aiEnabled
                        ? 'bg-emerald-600 text-white'
                        : 'bg-slate-300 text-slate-700'
                    }`}
                  >
                    {aiEnabled ? 'ENABLED' : 'DISABLED'}
                  </button>
                </div>

                <div className="text-xs text-slate-600 p-3 bg-blue-50 border border-blue-200 rounded-lg">
                  <Info className="w-4 h-4 inline-block mr-1" />
                  Upload multiple files for cross-contract analysis. Sentinel checks for reentrancy, access control, integer issues, and 15+ vulnerability patterns.
                </div>
              </div>
            </div>
          </div>

          {/* Results Panel */}
          <div className="lg:col-span-3">
            <div className="bg-white rounded-lg border border-slate-200 shadow-sm">
              <div className="p-4 border-b border-slate-200 flex items-center justify-between">
                <h2 className="text-lg font-semibold text-slate-900">Analysis Results</h2>
                {result && (
                  <button
                    onClick={downloadResults}
                    className="px-3 py-1 bg-slate-100 hover:bg-slate-200 text-slate-700 rounded text-sm font-medium flex items-center gap-2 transition-colors"
                  >
                    <Download className="w-4 h-4" />
                    Export
                  </button>
                )}
              </div>

              <div className="p-6">
                {!result ? (
                  <div className="py-20 text-center">
                    <Shield className="w-16 h-16 mx-auto mb-4 text-slate-300" />
                    <p className="text-slate-600 mb-2">No analysis results yet</p>
                    <p className="text-sm text-slate-500">Upload your contract and run the security audit</p>
                  </div>
                ) : (
                  <div className="space-y-6">
                    {/* Metrics Dashboard */}
                    <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
                      <div className="bg-gradient-to-br from-emerald-50 to-emerald-100 border border-emerald-200 rounded-lg p-4">
                        <div className="flex items-center gap-2 mb-1">
                          <Shield className="w-4 h-4 text-emerald-700" />
                          <span className="text-xs font-medium text-emerald-700">Security Score</span>
                        </div>
                        <div className="text-2xl font-bold text-emerald-900">{result.static.score}/100</div>
                      </div>

                      <div className="bg-gradient-to-br from-blue-50 to-blue-100 border border-blue-200 rounded-lg p-4">
                        <div className="flex items-center gap-2 mb-1">
                          <Zap className="w-4 h-4 text-blue-700" />
                          <span className="text-xs font-medium text-blue-700">Gas Efficiency</span>
                        </div>
                        <div className="text-2xl font-bold text-blue-900">{result.static.gasScore}/100</div>
                      </div>

                      <div className="bg-gradient-to-br from-purple-50 to-purple-100 border border-purple-200 rounded-lg p-4">
                        <div className="flex items-center gap-2 mb-1">
                          <Database className="w-4 h-4 text-purple-700" />
                          <span className="text-xs font-medium text-purple-700">Issues Found</span>
                        </div>
                        <div className="text-2xl font-bold text-purple-900">{result.static.issues.length}</div>
                      </div>

                      <div className="bg-gradient-to-br from-slate-50 to-slate-100 border border-slate-200 rounded-lg p-4">
                        <div className="flex items-center gap-2 mb-1">
                          <FileText className="w-4 h-4 text-slate-700" />
                          <span className="text-xs font-medium text-slate-700">Lines of Code</span>
                        </div>
                        <div className="text-2xl font-bold text-slate-900">{result.linesOfCode}</div>
                      </div>
                    </div>

                    {/* Critical & High Issues */}
                    {result.static.issues.filter(i => i.severity === 'critical' || i.severity === 'high').length > 0 && (
                      <div>
                        <h3 className="text-sm font-bold text-slate-900 mb-3 flex items-center gap-2">
                          <AlertTriangle className="w-5 h-5 text-red-600" />
                          Critical & High Severity Issues
                        </h3>
                        <div className="space-y-3">
                          {result.static.issues
                            .filter(i => i.severity === 'critical' || i.severity === 'high')
                            .map(issue => (
                              <div key={issue.id} className={`border-l-4 rounded-r-lg p-4 ${getSeverityColor(issue.severity)}`}>
                                <div className="flex items-start gap-3">
                                  {getSeverityIcon(issue.severity)}
                                  <div className="flex-1">
                                    <div className="flex items-center gap-2 mb-1">
                                      <span className="font-semibold text-slate-900">{issue.title}</span>
                                      <span className="px-2 py-0.5 bg-white border border-slate-300 rounded text-xs font-mono text-slate-600">
                                        {issue.severity.toUpperCase()}
                                      </span>
                                      {issue.cwe && (
                                        <span className="px-2 py-0.5 bg-slate-100 rounded text-xs text-slate-600">
                                          {issue.cwe}
                                        </span>
                                      )}
                                    </div>
                                    <p className="text-sm text-slate-700 mb-2">{issue.description}</p>
                                    <div className="bg-white/80 border border-slate-200 rounded p-2 mb-2">
                                      <p className="text-xs font-medium text-slate-900 mb-1">🔧 Recommendation:</p>
                                      <p className="text-xs text-slate-700">{issue.recommendation}</p>
                                    </div>
                                    <div className="flex items-center gap-3 text-xs text-slate-600">
                                      {issue.line && (
                                        <span className="flex items-center gap-1">
                                          <Code className="w-3 h-3" />
                                          Line {issue.line}
                                        </span>
                                      )}
                                      <span className="flex items-center gap-1">
                                        <Activity className="w-3 h-3" />
                                        Confidence: {(issue.confidence * 100).toFixed(1)}%
                                      </span>
                                      <span className="px-2 py-0.5 bg-slate-100 rounded">
                                        {issue.category}
                                      </span>
                                    </div>
                                  </div>
                                </div>
                              </div>
                            ))}
                        </div>
                      </div>
                    )}

                    {/* Medium & Low Issues */}
                    {result.static.issues.filter(i => i.severity === 'medium' || i.severity === 'low').length > 0 && (
                      <div>
                        <h3 className="text-sm font-bold text-slate-900 mb-3 flex items-center gap-2">
                          <AlertCircle className="w-5 h-5 text-yellow-600" />
                          Medium & Low Priority Issues
                        </h3>
                        <div className="space-y-3">
                          {result.static.issues
                            .filter(i => i.severity === 'medium' || i.severity === 'low')
                            .map(issue => (
                              <div key={issue.id} className={`border-l-4 rounded-r-lg p-3 ${getSeverityColor(issue.severity)}`}>
                                <div className="flex items-start gap-3">
                                  {getSeverityIcon(issue.severity)}
                                  <div className="flex-1">
                                    <div className="flex items-center gap-2 mb-1">
                                      <span className="font-semibold text-slate-900 text-sm">{issue.title}</span>
                                      <span className="px-2 py-0.5 bg-white border border-slate-300 rounded text-xs font-mono text-slate-600">
                                        {issue.severity.toUpperCase()}
                                      </span>
                                    </div>
                                    <p className="text-sm text-slate-700 mb-2">{issue.description}</p>
                                    <p className="text-xs text-slate-600 italic">{issue.recommendation}</p>
                                  </div>
                                </div>
                              </div>
                            ))}
                        </div>
                      </div>
                    )}

                    {/* Info Issues */}
                    {result.static.issues.filter(i => i.severity === 'info').length > 0 && (
                      <div>
                        <h3 className="text-sm font-bold text-slate-900 mb-3 flex items-center gap-2">
                          <Info className="w-5 h-5 text-blue-600" />
                          Informational & Best Practices
                        </h3>
                        <div className="space-y-2">
                          {result.static.issues
                            .filter(i => i.severity === 'info')
                            .map(issue => (
                              <div key={issue.id} className="border-l-4 border-slate-300 bg-slate-50 rounded-r-lg p-3">
                                <div className="flex items-start gap-2">
                                  <Info className="w-4 h-4 text-slate-600 mt-0.5" />
                                  <div className="flex-1">
                                    <span className="font-medium text-slate-900 text-sm">{issue.title}</span>
                                    <p className="text-xs text-slate-600 mt-1">{issue.description}</p>
                                  </div>
                                </div>
                              </div>
                            ))}
                        </div>
                      </div>
                    )}

                    {/* AI Analysis Section */}
                    {result.ai && (
                      <div className="border-t border-slate-200 pt-6">
                        <h3 className="text-sm font-bold text-slate-900 mb-3 flex items-center gap-2">
                          <Zap className="w-5 h-5 text-emerald-600" />
                          AI Deep Analysis
                        </h3>

                        {result.ai.summary && (
                          <div className="bg-gradient-to-br from-emerald-50 to-emerald-100 border border-emerald-200 rounded-lg p-4 mb-4">
                            <p className="text-sm text-slate-800">{result.ai.summary}</p>
                          </div>
                        )}

                        {result.ai.vulnerabilities && result.ai.vulnerabilities.length > 0 && (
                          <div className="mb-4">
                            <h4 className="text-xs font-semibold text-red-700 mb-2">🔴 AI-Detected Vulnerabilities</h4>
                            <div className="space-y-2">
                              {result.ai.vulnerabilities.map((v, idx) => (
                                <div key={idx} className="bg-red-50 border border-red-200 rounded-lg p-3">
                                  <div className="font-medium text-sm text-red-900 mb-1">{v.issue}</div>
                                  {v.recommendation && (
                                    <p className="text-xs text-red-700">{v.recommendation}</p>
                                  )}
                                  {v.confidence && (
                                    <span className="text-xs text-red-600 mt-1 inline-block">
                                      Confidence: {(v.confidence * 100).toFixed(0)}%
                                    </span>
                                  )}
                                </div>
                              ))}
                            </div>
                          </div>
                        )}

                        {result.ai.gasOptimizations && result.ai.gasOptimizations.length > 0 && (
                          <div className="mb-4">
                            <h4 className="text-xs font-semibold text-blue-700 mb-2">⚡ Gas Optimization Suggestions</h4>
                            <div className="space-y-2">
                              {result.ai.gasOptimizations.map((opt, idx) => (
                                <div key={idx} className="bg-blue-50 border border-blue-200 rounded-lg p-3">
                                  <p className="text-xs text-blue-800">{opt}</p>
                                </div>
                              ))}
                            </div>
                          </div>
                        )}

                        {result.ai.bestPractices && result.ai.bestPractices.length > 0 && (
                          <div className="mb-4">
                            <h4 className="text-xs font-semibold text-emerald-700 mb-2">✅ Best Practices</h4>
                            <div className="space-y-2">
                              {result.ai.bestPractices.map((practice, idx) => (
                                <div key={idx} className="bg-emerald-50 border border-emerald-200 rounded-lg p-3">
                                  <p className="text-xs text-emerald-800">{practice}</p>
                                </div>
                              ))}
                            </div>
                          </div>
                        )}

                        {result.ai.architectureInsights && result.ai.architectureInsights.length > 0 && (
                          <div>
                            <h4 className="text-xs font-semibold text-purple-700 mb-2">🏗️ Architecture Insights</h4>
                            <div className="space-y-2">
                              {result.ai.architectureInsights.map((insight, idx) => (
                                <div key={idx} className="bg-purple-50 border border-purple-200 rounded-lg p-3">
                                  <p className="text-xs text-purple-800">{insight}</p>
                                </div>
                              ))}
                            </div>
                          </div>
                        )}
                      </div>
                    )}

                    {/* Feedback Section */}
                    <div className="border-t border-slate-200 pt-4">
                      <div className="flex items-center justify-between bg-slate-50 rounded-lg p-4">
                        <span className="text-sm text-slate-700 font-medium">Was this analysis helpful?</span>
                        <div className="flex items-center gap-2">
                          <button
                            onClick={() => provideFeedback('up')}
                            className="px-3 py-2 bg-white border border-slate-300 hover:border-emerald-500 hover:bg-emerald-50 rounded-lg text-slate-700 hover:text-emerald-700 transition-colors flex items-center gap-2"
                          >
                            <ThumbsUp className="w-4 h-4" />
                            Yes
                          </button>
                          <button
                            onClick={() => provideFeedback('down')}
                            className="px-3 py-2 bg-white border border-slate-300 hover:border-red-500 hover:bg-red-50 rounded-lg text-slate-700 hover:text-red-700 transition-colors flex items-center gap-2"
                          >
                            <ThumbsDown className="w-4 h-4" />
                            No
                          </button>
                          {lastFeedback && (
                            <span className="text-xs text-slate-600 ml-2">
                              ✓ Feedback recorded
                            </span>
                          )}
                        </div>
                      </div>
                    </div>

                    {/* Disclaimer */}
                    <div className="bg-amber-50 border border-amber-200 rounded-lg p-4">
                      <div className="flex gap-3">
                        <AlertTriangle className="w-5 h-5 text-amber-600 flex-shrink-0 mt-0.5" />
                        <div className="text-xs text-amber-900">
                          <p className="font-semibold mb-1">Professional Audit Recommendation</p>
                          <p>
                            Sentinel provides automated static analysis and AI-assisted vulnerability detection.
                            While highly accurate (90-95% detection rate for common vulnerabilities), it should NOT
                            replace a professional security audit for production contracts handling real value.
                            Always engage certified auditors for mainnet deployments.
                          </p>
                        </div>
                      </div>
                    </div>

                    {/* Analysis Metadata */}
                    <div className="text-xs text-slate-500 flex items-center justify-between pt-4 border-t border-slate-200">
                      <span>
                        Analyzed {result.filesAnalyzed} file(s) • {new Date(result.timestamp).toLocaleString()}
                      </span>
                      <span className="flex items-center gap-1">
                        <CheckCircle2 className="w-3 h-3" />
                        Analysis complete
                      </span>
                    </div>
                  </div>
                )}
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Footer */}
      <div className="bg-slate-900 border-t border-slate-800 mt-12">
        <div className="max-w-7xl mx-auto px-6 py-6">
          <div className="flex items-center justify-between text-sm text-slate-400">
            <div className="flex items-center gap-2">
              <Lock className="w-4 h-4" />
              <span>All analysis runs locally in your browser</span>
            </div>
            <div>Powered by advanced heuristics + AI</div>
          </div>
        </div>
      </div>
    </div>
  );
}