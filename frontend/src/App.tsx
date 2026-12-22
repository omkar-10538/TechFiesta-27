
import { useRef, useState } from 'react'
import {
  ShieldCheck, LayoutDashboard, MessageSquare,
  Link2, QrCode, Phone, TrendingUp, LifeBuoy,
  ArrowRight, AlertTriangle, CheckCircle2,
  Shield, LockKeyhole, ScanLine, Sparkles,
  ExternalLink, ChevronRight, Upload, Menu,
  Info, RefreshCw, AlertCircle
} from 'lucide-react'
import {
  analyzeInvestment,
  analyzeMessage,
  analyzePhone,
  analyzeQrImage,
  analyzeUpi,
  analyzeUrl,
  ApiError,
} from './services/api'
import type { AnalysisResponse, RiskLevel } from './types/analysis'
import './App.css'

const MAX_MESSAGE_LENGTH = 5000
const MAX_URL_LENGTH = 2048
const MAX_UPI_LENGTH = 2048
const MAX_PHONE_LENGTH = 64
const MAX_PLATFORM_LENGTH = 120
const MAX_COMPANY_LENGTH = 200
const MAX_QR_FILE_BYTES = 5 * 1024 * 1024
const ALLOWED_QR_MIME_TYPES = new Set(['image/png', 'image/jpeg'])

const PHONE_COUNTRY_OPTIONS = [
  { code: 'IN', label: 'India (+91)' },
  { code: 'US', label: 'US / Canada (+1)' },
  { code: 'GB', label: 'UK (+44)' },
  { code: 'AE', label: 'UAE (+971)' },
  { code: 'SG', label: 'Singapore (+65)' },
  { code: 'AU', label: 'Australia (+61)' },
]

const RISK_META: Record<RiskLevel, { color: string; label: string; headline: string }> = {
  LOW: {
    color: '#059669',
    label: 'LOW RISK',
    headline: 'Low scam indicators'
  },
  MEDIUM: {
    color: '#d97706',
    label: 'MEDIUM RISK',
    headline: 'Suspicious patterns found'
  },
  HIGH: {
    color: '#ea580c',
    label: 'HIGH RISK',
    headline: 'Strong scam indicators'
  },
  CRITICAL: {
    color: '#dc2626',
    label: 'CRITICAL RISK',
    headline: 'High-concern scam indicators'
  }
}

const modules = [
  {
    id: 'message',
    name: 'Message Scanner',
    description: 'Detect suspicious SMS and WhatsApp messages.',
    icon: MessageSquare,
    color: '#2563eb',
    sample: 'URGENT: Your bank account will be blocked today. Update your KYC immediately at https://kyc-update.example',
    placeholder: 'Paste a suspicious SMS or WhatsApp message...',
  },
  {
    id: 'url',
    name: 'URL Scanner',
    description: 'Identify suspicious websites and phishing links.',
    icon: Link2,
    color: '#7c3aed',
    sample: 'https://secure-bank-verify.example/login',
    placeholder: 'Enter a suspicious website URL...',
  },
  {
    id: 'qr',
    name: 'QR & UPI Scanner',
    description: 'Review potentially unsafe payment requests.',
    icon: QrCode,
    color: '#0891b2',
    sample: 'upi://pay?pa=refund-demo@example&am=4999&cu=INR',
    placeholder: 'Enter a UPI ID or payment URI...',
  },
  {
    id: 'phone',
    name: 'Phone Scanner',
    description: 'Validate phone numbers and assess suspicious caller behaviour.',
    icon: Phone,
    color: '#ea580c',
    sample: 'A caller claiming to be bank support asked me to share my OTP to avoid account blocking.',
    placeholder: 'Describe what the caller said or asked (optional)...',
  },
  {
    id: 'investment',
    name: 'Investment Scanner',
    description: 'Identify potentially fraudulent investment offers.',
    icon: TrendingUp,
    color: '#059669',
    sample: 'Invest ₹5,000 today and receive guaranteed ₹50,000 in 7 days. Limited slots available!',
    placeholder: 'Paste a suspicious investment offer...',
  }
]

function App() {
  const [page, setPage] = useState('dashboard')
  const [input, setInput] = useState('')
  const [phoneNumber, setPhoneNumber] = useState('')
  const [countryCode, setCountryCode] = useState('IN')
  const [investmentPlatform, setInvestmentPlatform] = useState('')
  const [claimedCompany, setClaimedCompany] = useState('')
  const [analysisResult, setAnalysisResult] = useState<AnalysisResponse | null>(null)
  const [errorMessage, setErrorMessage] = useState<string | null>(null)
  const [loading, setLoading] = useState(false)
  const [mobileMenu, setMobileMenu] = useState(false)
  const [fileName, setFileName] = useState('')
  const [qrFile, setQrFile] = useState<File | null>(null)
  const abortRef = useRef<AbortController | null>(null)
  const fileInputRef = useRef<HTMLInputElement | null>(null)

  const active = modules.find(m => m.id === page)
  const isLiveMessageScanner = page === 'message'
  const isLiveUrlScanner = page === 'url'
  const isLiveQrScanner = page === 'qr'
  const isLivePhoneScanner = page === 'phone'
  const isLiveInvestmentScanner = page === 'investment'
  const maxInputLength = isLiveUrlScanner
    ? MAX_URL_LENGTH
    : isLiveQrScanner
      ? MAX_UPI_LENGTH
      : MAX_MESSAGE_LENGTH

  function cancelPendingRequest() {
    if (abortRef.current) {
      abortRef.current.abort()
      abortRef.current = null
    }
  }

  function clearQrFile() {
    setQrFile(null)
    setFileName('')
    if (fileInputRef.current) {
      fileInputRef.current.value = ''
    }
  }

  function handleQrFileChange(file: File | null) {
    setAnalysisResult(null)
    setErrorMessage(null)

    if (!file) {
      clearQrFile()
      return
    }
    const lowerName = file.name.toLowerCase()
    const validMime = ALLOWED_QR_MIME_TYPES.has(file.type)
    const validExt = lowerName.endsWith('.png') || lowerName.endsWith('.jpg') || lowerName.endsWith('.jpeg')
    if (!validMime && !validExt) {
      clearQrFile()
      setErrorMessage('Unsupported image format. Please upload a PNG or JPEG image.')
      return
    }
    if (file.size === 0) {
      clearQrFile()
      setErrorMessage('The selected image file is empty.')
      return
    }
    if (file.size > MAX_QR_FILE_BYTES) {
      clearQrFile()
      setErrorMessage('Image file exceeds the 5 MB limit. Please upload a smaller PNG or JPEG image.')
      return
    }
    setQrFile(file)
    setFileName(file.name)
    setInput('')
  }

  function navigate(id: string) {
    cancelPendingRequest()
    setPage(id)
    setInput('')
    setPhoneNumber('')
    setCountryCode('IN')
    setInvestmentPlatform('')
    setClaimedCompany('')
    setAnalysisResult(null)
    setErrorMessage(null)
    setLoading(false)
    clearQrFile()
    setMobileMenu(false)
  }

  async function analyze() {
    if (loading) return

    setAnalysisResult(null)

    if (isLiveQrScanner && qrFile) {
      cancelPendingRequest()
      const controller = new AbortController()
      abortRef.current = controller

      setErrorMessage(null)
      setLoading(true)
      try {
        const data = await analyzeQrImage(qrFile, controller.signal)
        setAnalysisResult(data)
      } catch (err) {
        if (err instanceof DOMException && err.name === 'AbortError') {
          return
        }
        const message =
          err instanceof ApiError
            ? err.message
            : 'Unable to decode this QR image right now. Please try again.'
        setErrorMessage(message)
      } finally {
        if (abortRef.current === controller) {
          abortRef.current = null
          setLoading(false)
        }
      }
      return
    }

    if (isLivePhoneScanner) {
      const trimmedPhone = phoneNumber.trim()
      const trimmedDescription = input.trim()

      if (!trimmedPhone) {
        setErrorMessage('Please enter a phone number before analyzing.')
        return
      }
      if (trimmedPhone.length > MAX_PHONE_LENGTH) {
        setErrorMessage(
          `Phone number is too long (${trimmedPhone.length} characters). Please limit input to ${MAX_PHONE_LENGTH} characters.`
        )
        return
      }
      if (trimmedDescription.length > MAX_MESSAGE_LENGTH) {
        setErrorMessage(
          `Caller description is too long (${trimmedDescription.length} characters). Please limit input to ${MAX_MESSAGE_LENGTH} characters.`
        )
        return
      }

      cancelPendingRequest()
      const controller = new AbortController()
      abortRef.current = controller

      setErrorMessage(null)
      setLoading(true)
      try {
        const data = await analyzePhone(
          trimmedPhone,
          trimmedDescription,
          countryCode,
          controller.signal,
        )
        setAnalysisResult(data)
      } catch (err) {
        if (err instanceof DOMException && err.name === 'AbortError') {
          return
        }
        const message =
          err instanceof ApiError
            ? err.message
            : 'Unable to analyze this phone number right now. Please try again.'
        setErrorMessage(message)
      } finally {
        if (abortRef.current === controller) {
          abortRef.current = null
          setLoading(false)
        }
      }
      return
    }

    if (isLiveInvestmentScanner) {
      const trimmedOffer = input.trim()
      const trimmedPlatform = investmentPlatform.trim()
      const trimmedCompany = claimedCompany.trim()

      if (!trimmedOffer) {
        setErrorMessage('Please enter an investment offer or pitch before analyzing.')
        return
      }
      if (trimmedOffer.length > MAX_MESSAGE_LENGTH) {
        setErrorMessage(
          `Investment offer is too long (${trimmedOffer.length} characters). Please limit input to ${MAX_MESSAGE_LENGTH} characters.`
        )
        return
      }
      if (trimmedPlatform.length > MAX_PLATFORM_LENGTH) {
        setErrorMessage(
          `Platform name is too long (max ${MAX_PLATFORM_LENGTH} characters).`
        )
        return
      }
      if (trimmedCompany.length > MAX_COMPANY_LENGTH) {
        setErrorMessage(
          `Company name is too long (max ${MAX_COMPANY_LENGTH} characters).`
        )
        return
      }

      cancelPendingRequest()
      const controller = new AbortController()
      abortRef.current = controller

      setErrorMessage(null)
      setLoading(true)
      try {
        const data = await analyzeInvestment(
          trimmedOffer,
          trimmedPlatform || undefined,
          trimmedCompany || undefined,
          controller.signal,
        )
        setAnalysisResult(data)
      } catch (err) {
        if (err instanceof DOMException && err.name === 'AbortError') {
          return
        }
        const message =
          err instanceof ApiError
            ? err.message
            : 'Unable to analyze this investment offer right now. Please try again.'
        setErrorMessage(message)
      } finally {
        if (abortRef.current === controller) {
          abortRef.current = null
          setLoading(false)
        }
      }
      return
    }

    const trimmed = input.trim()

    if (!trimmed) {
      setErrorMessage(
        isLiveQrScanner
          ? 'Please upload a PNG/JPEG QR image or enter a UPI URI / UPI ID before analyzing.'
          : isLiveUrlScanner
            ? 'Please enter a website URL before analyzing.'
            : 'Please paste an SMS or WhatsApp message before analyzing.'
      )
      return
    }
    if (trimmed.length > maxInputLength) {
      setErrorMessage(
        isLiveQrScanner
          ? `UPI URI is too long (${trimmed.length} characters). Please limit input to ${MAX_UPI_LENGTH} characters.`
          : isLiveUrlScanner
            ? `URL is too long (${trimmed.length} characters). Please limit input to ${MAX_URL_LENGTH} characters.`
            : `Message is too long (${trimmed.length} characters). Please limit input to ${MAX_MESSAGE_LENGTH} characters.`
      )
      return
    }

    cancelPendingRequest()
    const controller = new AbortController()
    abortRef.current = controller

    setErrorMessage(null)
    setLoading(true)
    try {
      const data = isLiveQrScanner
        ? await analyzeUpi(trimmed, controller.signal)
        : isLiveUrlScanner
          ? await analyzeUrl(trimmed, controller.signal)
          : await analyzeMessage(trimmed, controller.signal)
      setAnalysisResult(data)
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') {
        return
      }
      const message =
        err instanceof ApiError
          ? err.message
          : isLiveQrScanner
            ? 'Unable to analyze this UPI request right now. Please try again.'
            : isLiveUrlScanner
              ? 'Unable to analyze this URL right now. Please try again.'
              : 'Unable to analyze this message right now. Please try again.'
      setErrorMessage(message)
    } finally {
      if (abortRef.current === controller) {
        abortRef.current = null
        setLoading(false)
      }
    }
  }

  return (
    <div className="app-shell">

      <aside className={`sidebar ${mobileMenu ? 'open' : ''}`}>
        <div className="brand">
          <div className="brand-icon"><ShieldCheck size={29} /></div>
          <div>
            <strong>ScamShield<span>.</span></strong>
            <small>YOUR DIGITAL GUARDIAN</small>
          </div>
        </div>

        <div className="nav-label">WORKSPACE</div>

        <button
          className={`nav-item ${page === 'dashboard' ? 'selected' : ''}`}
          onClick={() => navigate('dashboard')}
        >
          <LayoutDashboard size={19} /> Dashboard
        </button>

        <div className="nav-label">DETECTION TOOLS</div>

        {modules.map(m => (
          <button
            key={m.id}
            className={`nav-item ${page === m.id ? 'selected' : ''}`}
            onClick={() => navigate(m.id)}
          >
            <m.icon size={19} /> {m.name}
          </button>
        ))}

        <div className="nav-label">SUPPORT</div>

        <button
          className={`nav-item ${page === 'help' ? 'selected' : ''}`}
          onClick={() => navigate('help')}
        >
          <LifeBuoy size={19} /> Victim Assistance
        </button>

        <div className="sidebar-bottom">
          <div className="privacy-box">
            <LockKeyhole size={22} />
            <strong>Privacy first</strong>
            <p>No accounts. No persistent scan history.</p>
          </div>
          <small>ScamShield • TechFiesta 2027</small>
        </div>
      </aside>

      <main className="main">

        <header className="topbar">
          <div className="breadcrumb">
            <button className="mobile-toggle" onClick={() => setMobileMenu(!mobileMenu)}>
              <Menu size={23} />
            </button>
            Workspace <ChevronRight size={15} />
            <strong>{active?.name || (page === 'help' ? 'Victim Assistance' : 'Dashboard')}</strong>
          </div>
          <div className="demo-badge">
            <span className="status-dot" /> Live Analysis Workspace
          </div>
        </header>

        <div className="content">

          {page === 'dashboard' && (
            <>
              <div className="eyebrow">
                <ShieldCheck size={17} /> INTELLIGENT FINANCIAL PROTECTION
              </div>

              <section className="hero">
                <div className="hero-content">
                  <div className="hero-tag">
                    <Sparkles size={15} /> Explainable AI • India First
                  </div>
                  <h1>Stay one step<br />ahead of <span>scammers.</span></h1>
                  <p>
                    Identify suspicious messages, links and payment requests
                    with intelligent, transparent risk assessments.
                  </p>
                  <button className="primary-button" onClick={() => navigate('message')}>
                    Start a scan <ArrowRight size={19} />
                  </button>
                </div>

                <div className="hero-art">
                  <div className="orbit orbit-one" />
                  <div className="orbit orbit-two" />
                  <div className="hero-shield">
                    <ShieldCheck size={108} strokeWidth={1.3} />
                  </div>
                  <div className="floating-icon floating-one"><LockKeyhole size={24} /></div>
                  <div className="floating-icon floating-two"><ScanLine size={25} /></div>
                  <div className="floating-icon floating-three"><CheckCircle2 size={24} /></div>
                </div>
              </section>

              <div className="stats-grid">
                <div className="stat-card">
                  <div className="stat-icon blue"><ScanLine /></div>
                  <div><small>Detection modules</small><h2>05</h2><p>Multi-channel protection</p></div>
                </div>
                <div className="stat-card">
                  <div className="stat-icon green"><LockKeyhole /></div>
                  <div><small>Persistent scan storage</small><h2>Zero</h2><p>Privacy-first design</p></div>
                </div>
                <div className="stat-card">
                  <div className="stat-icon purple"><Sparkles /></div>
                  <div><small>Risk assessment</small><h2>XAI</h2><p>Evidence-based design</p></div>
                </div>
              </div>

              <div className="section-heading">
                <div>
                  <h2>Detection tools</h2>
                  <p>Choose what you want to investigate.</p>
                </div>
                <span className="muted">5 modules available</span>
              </div>

              <div className="module-grid">
                {modules.map(m => (
                  <button className="module-card" key={m.id} onClick={() => navigate(m.id)}>
                    <div className="module-icon" style={{ color: m.color, background: `${m.color}12` }}>
                      <m.icon size={25} />
                    </div>
                    <h3>{m.name}</h3>
                    <p>{m.description}</p>
                    <div className="module-link">Open scanner <ArrowRight size={16} /></div>
                  </button>
                ))}

                <button className="module-card assistance-card" onClick={() => navigate('help')}>
                  <div className="module-icon"><LifeBuoy size={25} /></div>
                  <h3>Victim Assistance</h3>
                  <p>Already affected by a scam? Get immediate recovery guidance.</p>
                  <div className="module-link">Get help <ArrowRight size={16} /></div>
                </button>
              </div>
            </>
          )}

          {active && (
            <>
              <div className="page-heading">
                <div className="module-icon" style={{ color: active.color, background: `${active.color}12` }}>
                  <active.icon size={29} />
                </div>
                <div>
                  <h1>{active.name}</h1>
                  <p>{active.description}</p>
                </div>
              </div>


              <div className="scanner-grid">
                <section className="panel">
                  <h2>Analyze suspicious content</h2>
                  <p className="muted">
                    {isLiveQrScanner
                      ? 'Upload a PNG/JPEG QR image to decode in memory, or paste a UPI URI / ID directly.'
                      : isLivePhoneScanner
                        ? 'Enter a phone number to validate its format and region, and optionally describe what the caller said.'
                        : isLiveInvestmentScanner
                          ? 'Paste an investment pitch or message for deterministic scam-pattern analysis.'
                          : isLiveUrlScanner
                            ? 'Enter a suspicious website URL for offline structural and phishing-risk analysis.'
                            : isLiveMessageScanner
                              ? 'Paste a suspicious SMS or WhatsApp message for live rule-based risk analysis.'
                              : 'Explore how ScamShield would assess potential threats.'}
                  </p>

                  {isLivePhoneScanner && (
                    <>
                      <label className="field-label" htmlFor="phone-number-input">
                        Phone number & default country
                      </label>
                      <div className="phone-input-row">
                        <select
                          aria-label="Default country code"
                          className="phone-select"
                          value={countryCode}
                          onChange={e => {
                            setCountryCode(e.target.value)
                            setAnalysisResult(null)
                            setErrorMessage(null)
                          }}
                        >
                          {PHONE_COUNTRY_OPTIONS.map(opt => (
                            <option key={opt.code} value={opt.code}>
                              {opt.label}
                            </option>
                          ))}
                        </select>
                        <input
                          id="phone-number-input"
                          type="tel"
                          className="phone-input"
                          value={phoneNumber}
                          onChange={e => {
                            setPhoneNumber(e.target.value)
                            setAnalysisResult(null)
                            setErrorMessage(null)
                          }}
                          placeholder="e.g. +91 98765 43210 or 9876543210"
                          maxLength={MAX_PHONE_LENGTH}
                        />
                      </div>
                    </>
                  )}

                  <label className="field-label">
                    {isLiveQrScanner
                      ? 'UPI payment URI or UPI ID'
                      : isLivePhoneScanner
                        ? 'Caller behaviour description (optional)'
                        : isLiveInvestmentScanner
                          ? 'Investment offer or pitch'
                          : 'Content to analyze'}
                  </label>

                  <textarea
                    value={input}
                    onChange={e => {
                      setInput(e.target.value)
                      if (isLiveQrScanner && qrFile) {
                        clearQrFile()
                      }
                      setAnalysisResult(null)
                      setErrorMessage(null)
                    }}
                    placeholder={active.placeholder}
                    rows={isLiveUrlScanner || isLiveQrScanner || isLivePhoneScanner ? 4 : 7}
                  />

                  {isLiveInvestmentScanner && (
                    <div className="investment-fields-row">
                      <div className="investment-field">
                        <label className="field-label" htmlFor="investment-platform-input">
                          Platform (optional)
                        </label>
                        <input
                          id="investment-platform-input"
                          type="text"
                          className="phone-input"
                          value={investmentPlatform}
                          onChange={e => {
                            setInvestmentPlatform(e.target.value)
                            setAnalysisResult(null)
                            setErrorMessage(null)
                          }}
                          placeholder="e.g. Telegram, WhatsApp, Instagram"
                          maxLength={MAX_PLATFORM_LENGTH}
                        />
                      </div>
                      <div className="investment-field">
                        <label className="field-label" htmlFor="investment-company-input">
                          Claimed company / advisor (optional)
                        </label>
                        <input
                          id="investment-company-input"
                          type="text"
                          className="phone-input"
                          value={claimedCompany}
                          onChange={e => {
                            setClaimedCompany(e.target.value)
                            setAnalysisResult(null)
                            setErrorMessage(null)
                          }}
                          placeholder="e.g. AlphaWealth VIP, SEBI-reg firm"
                          maxLength={MAX_COMPANY_LENGTH}
                        />
                      </div>
                    </div>
                  )}

                  {!qrFile && (
                    <div className={`char-count ${input.length > maxInputLength ? 'over-limit' : ''}`}>
                      {input.length} / {maxInputLength} characters
                    </div>
                  )}

                  {isLiveQrScanner && (
                    <div className="qr-upload-wrapper">
                      <label className="upload-box">
                        <Upload size={26} />
                        <strong>{fileName || 'Upload QR code image (PNG or JPEG, max 5 MB)'}</strong>
                        <small>
                          {fileName
                            ? 'Ready to decode in memory on click'
                            : 'Images are processed in memory and never stored'}
                        </small>
                        <input
                          ref={fileInputRef}
                          type="file"
                          accept="image/png,image/jpeg,.png,.jpg,.jpeg"
                          hidden
                          onChange={e => handleQrFileChange(e.target.files?.[0] || null)}
                        />
                      </label>
                      {fileName && (
                        <button
                          type="button"
                          className="clear-file-btn"
                          onClick={clearQrFile}
                        >
                          Remove selected image
                        </button>
                      )}
                    </div>
                  )}

                  <button
                    className="sample-button"
                    onClick={() => {
                      clearQrFile()
                      if (isLivePhoneScanner) {
                        setPhoneNumber('+91 98765 43210')
                        setCountryCode('IN')
                      }
                      if (isLiveInvestmentScanner) {
                        setInvestmentPlatform('Telegram')
                        setClaimedCompany('AlphaWealth VIP Signals')
                      }
                      setInput(active.sample)
                      setAnalysisResult(null)
                      setErrorMessage(null)
                    }}
                  >
                    <Sparkles size={16} /> Load example
                  </button>

                  <button
                    className="primary-button analyze-button"
                    onClick={analyze}
                    disabled={loading}
                  >
                    {loading ? <RefreshCw className="spin" size={19} /> : <ScanLine size={19} />}
                    {loading
                      ? (isLiveQrScanner
                          ? (qrFile ? 'Decoding QR image...' : 'Analyzing UPI request...')
                          : isLivePhoneScanner
                            ? 'Analyzing phone & caller...'
                            : isLiveInvestmentScanner
                              ? 'Analyzing investment offer...'
                              : isLiveUrlScanner
                                ? 'Analyzing URL...'
                                : 'Analyzing message...')
                      : (isLiveQrScanner && qrFile ? 'Decode & analyze QR' : 'Analyze threat')}
                  </button>

                  {errorMessage && (
                    <div className="input-error" role="alert">
                      <AlertCircle size={16} /> {errorMessage}
                    </div>
                  )}

                  <div className="privacy-note">
                    <LockKeyhole size={15} />{' '}
                    {isLiveQrScanner
                      ? 'Decoded and analyzed in memory. Images and UPI IDs are never stored or logged.'
                      : isLivePhoneScanner
                        ? 'Analyzed in memory by the ScamShield API. Phone numbers and descriptions are never stored or logged.'
                        : isLiveInvestmentScanner
                          ? 'Analyzed in memory by the ScamShield API. Offers are never stored or logged.'
                          : isLiveUrlScanner
                            ? 'Analyzed offline by the ScamShield API. Never visited, stored, or logged.'
                            : isLiveMessageScanner
                              ? 'Analyzed in memory by the ScamShield API. Never stored or logged.'
                              : 'Input remains in this browser session.'}
                  </div>
                </section>

                <section className="panel result-panel">
                  <div className="result-header">
                    <h2>Risk assessment</h2>
                    <span className="small-badge live-badge">
                      LIVE API
                    </span>
                  </div>

                  {loading ? (
                      <div className="empty-state">
                        <div className="empty-icon"><RefreshCw className="spin" size={44} strokeWidth={1.6} /></div>
                        <h3>
                          {isLiveQrScanner
                            ? (qrFile ? 'Decoding QR image' : 'Analyzing UPI request')
                            : isLivePhoneScanner
                              ? 'Analyzing phone & caller'
                              : isLiveInvestmentScanner
                                ? 'Analyzing investment offer'
                                : isLiveUrlScanner
                                  ? 'Analyzing URL'
                                  : 'Analyzing message'}
                        </h3>
                        <p>
                          {isLiveQrScanner
                            ? 'Safely decoding and inspecting payment structure, payee fields, amounts, and suspicious context.'
                            : isLivePhoneScanner
                              ? 'Validating phone format, region, and number type, and checking caller behaviour for social-engineering indicators.'
                              : isLiveInvestmentScanner
                                ? 'Checking for guaranteed-return claims, artificial urgency, regulatory impersonation, withdrawal fees, and Ponzi patterns.'
                                : isLiveUrlScanner
                                  ? 'Checking domain structure, subdomains, punycode, shorteners, parameters, and lookalike brands offline.'
                                  : 'Checking for urgency tactics, KYC/account threats, credential requests, and suspicious links.'}
                        </p>
                      </div>
                    ) : errorMessage && !analysisResult ? (
                      <div className="error-state" role="alert">
                        <div className="error-icon"><AlertCircle size={40} strokeWidth={1.6} /></div>
                        <h3>Analysis unavailable</h3>
                        <p>{errorMessage}</p>
                        <button className="sample-button" onClick={analyze}>
                          <RefreshCw size={15} /> Try again
                        </button>
                      </div>
                    ) : !analysisResult ? (
                      <div className="empty-state">
                        <div className="empty-icon"><Shield size={52} strokeWidth={1.4} /></div>
                        <h3>Ready to analyze</h3>
                        <p>
                          {isLiveQrScanner
                            ? 'Upload a PNG/JPEG QR code or paste a UPI URI / ID to inspect it safely.'
                            : isLivePhoneScanner
                              ? 'Enter a phone number and optional caller description, or load the example, to run a real risk assessment.'
                              : isLiveInvestmentScanner
                                ? 'Paste an investment offer and optional platform/company details, or load the example, to run a real risk assessment.'
                                : isLiveUrlScanner
                                  ? 'Enter a website URL, or load the example, to run an offline structural risk assessment.'
                                  : 'Paste an SMS or WhatsApp message, or load the example, to run a real risk assessment.'}
                        </p>
                      </div>
                    ) : (
                      <>
                        {(() => {
                          const meta = RISK_META[analysisResult.risk_level]
                          const levelClass = analysisResult.risk_level.toLowerCase()
                          return (
                            <>
                              <div className={`risk-summary risk-${levelClass}`}>
                                <div
                                  className="risk-ring"
                                  style={{
                                    background: `conic-gradient(${meta.color} ${analysisResult.risk_score}%, #e8edf3 0)`
                                  }}
                                >
                                  <div className="risk-ring-inner">
                                    <strong style={{ color: meta.color }}>{analysisResult.risk_score}</strong>
                                    <small>OUT OF 100</small>
                                  </div>
                                </div>
                                <div>
                                  <span className={`risk-badge badge-${levelClass}`}>
                                    {analysisResult.risk_level === 'LOW'
                                      ? <CheckCircle2 size={15} />
                                      : <AlertTriangle size={15} />}
                                    {meta.label}
                                  </span>
                                  <h3>{meta.headline}</h3>
                                  <p>{analysisResult.summary}</p>
                                </div>
                              </div>

                              <h3 className="subheading">
                                Verified detection indicators ({analysisResult.indicators.length})
                              </h3>
                              {analysisResult.indicators.length === 0 ? (
                                <div className="clean-indicator">
                                  <CheckCircle2 size={18} />
                                  {isLiveUrlScanner
                                    ? 'No common suspicious patterns were flagged in this URL.'
                                    : isLivePhoneScanner
                                      ? 'No suspicious caller-behaviour or format indicators were flagged.'
                                      : isLiveInvestmentScanner
                                        ? 'No common investment-scam patterns were flagged in this text.'
                                        : 'No common scam patterns were flagged in this message.'}
                                </div>
                              ) : (
                                <div className="indicators">
                                  {analysisResult.indicators.map(item => (
                                    <div className={`indicator indicator-${item.severity.toLowerCase()}`} key={item.id}>
                                      <div className="indicator-head">
                                        <span className="indicator-title">
                                          <AlertTriangle size={16} /> {item.title}
                                        </span>
                                        <span className="indicator-meta">
                                          {item.severity} • +{item.weight}
                                        </span>
                                      </div>
                                      <p className="indicator-desc">{item.description}</p>
                                      {item.evidence.length > 0 && (
                                        <div className="evidence-list">
                                          {item.evidence.map(ev => (
                                            <span className="evidence-chip" key={ev}>{ev}</span>
                                          ))}
                                        </div>
                                      )}
                                    </div>
                                  ))}
                                </div>
                              )}

                              {analysisResult.phone_metadata && (
                                <div className="explanation extracted-box">
                                  <h3><Phone size={17} /> Phone number metadata (reputation unverified)</h3>
                                  <div className="extracted-group">
                                    <div className="extracted-item">
                                      <strong>Formatted number</strong>
                                      <code>
                                        {analysisResult.phone_metadata.international_format ||
                                          analysisResult.phone_metadata.e164 ||
                                          analysisResult.phone_metadata.raw_input}
                                      </code>
                                      <small>
                                        Validation:{' '}
                                        {analysisResult.phone_metadata.is_valid_number
                                          ? 'Valid phone number format'
                                          : 'Invalid or unrecognized format'}
                                        {analysisResult.phone_metadata.national_format
                                          ? ` • National: ${analysisResult.phone_metadata.national_format}`
                                          : ''}
                                      </small>
                                    </div>
                                    <div className="extracted-item">
                                      <strong>Country & region</strong>
                                      <code>
                                        {analysisResult.phone_metadata.country_or_region || 'Unknown'}
                                        {analysisResult.phone_metadata.region_code
                                          ? ` (${analysisResult.phone_metadata.region_code})`
                                          : ''}
                                        {analysisResult.phone_metadata.country_code
                                          ? ` • +${analysisResult.phone_metadata.country_code}`
                                          : ''}
                                      </code>
                                      <small>
                                        Scope:{' '}
                                        {analysisResult.phone_metadata.is_indian_number
                                          ? 'Indian number'
                                          : analysisResult.phone_metadata.is_international
                                            ? 'International number'
                                            : 'Unclassified'}
                                      </small>
                                    </div>
                                    <div className="extracted-item">
                                      <strong>Number type & carrier hint</strong>
                                      <code>
                                        {analysisResult.phone_metadata.number_type.replace(/_/g, ' ')}
                                        {analysisResult.phone_metadata.carrier_name
                                          ? ` • ${analysisResult.phone_metadata.carrier_name}`
                                          : ''}
                                      </code>
                                    </div>
                                    <small className="identity-note">
                                      {analysisResult.phone_metadata.identity_note}
                                    </small>
                                  </div>
                                </div>
                              )}

                              {analysisResult.qr_metadata && (
                                <div className="explanation extracted-box">
                                  <h3><QrCode size={17} /> Decoded QR result (processed in memory)</h3>
                                  <div className="extracted-group">
                                    <div className="extracted-item">
                                      <strong>Payload type</strong>
                                      <code>{analysisResult.qr_metadata.content_type.replace('_', ' ').toUpperCase()}</code>
                                      <small>
                                        {analysisResult.qr_metadata.image_format} • {analysisResult.qr_metadata.image_dimensions} • {analysisResult.qr_metadata.qr_format}
                                      </small>
                                    </div>
                                    <div className="extracted-item">
                                      <strong>Decoded content (not opened)</strong>
                                      <code>{analysisResult.qr_metadata.decoded_content}</code>
                                    </div>
                                  </div>
                                </div>
                              )}

                              {analysisResult.upi_metadata && (
                                <div className="explanation extracted-box">
                                  <h3><Info size={17} /> Parsed UPI payment details (identity unverified)</h3>
                                  <div className="extracted-group">
                                    <div className="extracted-item">
                                      <strong>URI scheme</strong>
                                      <code>{analysisResult.upi_metadata.uri_scheme}</code>
                                      <small>
                                        Structure: {analysisResult.upi_metadata.is_valid_structure ? 'Valid minimum fields' : 'Incomplete or invalid'}
                                      </small>
                                    </div>
                                    <div className="extracted-item">
                                      <strong>Payee UPI ID (pa)</strong>
                                      <code>{analysisResult.upi_metadata.payee_vpa || 'Not provided'}</code>
                                    </div>
                                    <div className="extracted-item">
                                      <strong>Declared payee name (pn)</strong>
                                      <code>{analysisResult.upi_metadata.payee_name || 'Not provided'}</code>
                                    </div>
                                    <div className="extracted-item">
                                      <strong>Amount & currency</strong>
                                      <code>
                                        {analysisResult.upi_metadata.amount
                                          ? `${analysisResult.upi_metadata.currency || 'Unspecified'} ${analysisResult.upi_metadata.amount}`
                                          : 'Not pre-filled'}
                                      </code>
                                    </div>
                                    {analysisResult.upi_metadata.transaction_ref && (
                                      <div className="extracted-item">
                                        <strong>Transaction reference (tr)</strong>
                                        <code>{analysisResult.upi_metadata.transaction_ref}</code>
                                      </div>
                                    )}
                                    {analysisResult.upi_metadata.transaction_note && (
                                      <div className="extracted-item">
                                        <strong>Transaction note (tn)</strong>
                                        <code>{analysisResult.upi_metadata.transaction_note}</code>
                                      </div>
                                    )}
                                    <small className="identity-note">{analysisResult.upi_metadata.identity_note}</small>
                                  </div>
                                </div>
                              )}

                              {analysisResult.url_metadata ? (
                                <div className="explanation extracted-box">
                                  <h3><Info size={17} /> URL structure breakdown (not visited)</h3>
                                  <div className="extracted-group">
                                    <div className="extracted-item">
                                      <strong>Defanged URL</strong>
                                      <code>{analysisResult.url_metadata.defanged_url}</code>
                                    </div>
                                    <div className="extracted-item">
                                      <strong>Registered domain</strong>
                                      <code>{analysisResult.url_metadata.registered_domain || analysisResult.url_metadata.hostname}</code>
                                      {analysisResult.url_metadata.subdomain && (
                                        <small>Subdomain: {analysisResult.url_metadata.subdomain}</small>
                                      )}
                                    </div>
                                    {analysisResult.url_metadata.decoded_hostname && (
                                      <div className="extracted-item">
                                        <strong>Decoded punycode hostname</strong>
                                        <code>{analysisResult.url_metadata.decoded_hostname}</code>
                                      </div>
                                    )}
                                    {analysisResult.url_metadata.query_param_keys.length > 0 && (
                                      <div className="extracted-item">
                                        <strong>Query parameter names (values omitted)</strong>
                                        <code>{analysisResult.url_metadata.query_param_keys.join(', ')}</code>
                                      </div>
                                    )}
                                  </div>
                                </div>
                              ) : (analysisResult.extracted_urls.length > 0 ||
                                analysisResult.extracted_phone_numbers.length > 0) && (
                                <div className="explanation extracted-box">
                                  <h3><Info size={17} /> Extracted references (not visited)</h3>
                                  {analysisResult.extracted_urls.length > 0 && (
                                    <div className="extracted-group">
                                      <strong>Links found (defanged):</strong>
                                      {analysisResult.extracted_urls.map(u => (
                                        <div className="extracted-item" key={u.url}>
                                          <code>{u.defanged_url}</code>
                                          {u.flags.length > 0 && (
                                            <small>{u.flags.join(', ').replace(/_/g, ' ')}</small>
                                          )}
                                        </div>
                                      ))}
                                    </div>
                                  )}
                                  {analysisResult.extracted_phone_numbers.length > 0 && (
                                    <div className="extracted-group">
                                      <strong>Phone numbers found:</strong>
                                      {analysisResult.extracted_phone_numbers.map(p => (
                                        <div className="extracted-item" key={p.display}>
                                          <code>{p.display}</code>
                                          <small>Not flagged by familiarity alone</small>
                                        </div>
                                      ))}
                                    </div>
                                  )}
                                </div>
                              )}

                              <div className="explanation">
                                <h3><Sparkles size={19} /> Analysis Method & Note</h3>
                                <p>
                                  Method: <strong>{analysisResult.analysis_method.replace(/_/g, ' ')}</strong>.{' '}
                                  {analysisResult.disclaimer}
                                </p>
                              </div>

                              {analysisResult.ai_explanation && (
                                <div className="ai-explanation-box">
                                  <div className="ai-explanation-head">
                                    <h3><Sparkles size={16} /> AI Explanation & Context</h3>
                                    <span
                                      className={`ai-status-pill ${analysisResult.ai_explanation.status}`}
                                    >
                                      {analysisResult.ai_explanation.status === 'available'
                                        ? `AI ACTIVE${analysisResult.ai_explanation.model ? ` • ${analysisResult.ai_explanation.model}` : ''}`
                                        : 'AI UNAVAILABLE'}
                                    </span>
                                  </div>

                                  {analysisResult.ai_explanation.status === 'available' ? (
                                    <>
                                      <p className="ai-summary-text">
                                        {analysisResult.ai_explanation.summary_explanation}
                                      </p>

                                      {analysisResult.ai_explanation.indicator_explanations.length > 0 && (
                                        <div className="ai-subsection">
                                          <strong className="ai-subsection-title">
                                            Why these verified indicators matter
                                          </strong>
                                          <ul className="ai-list">
                                            {analysisResult.ai_explanation.indicator_explanations.map(item => {
                                              const matched = analysisResult.indicators.find(
                                                ind => ind.id === item.indicator_id
                                              )
                                              return (
                                                <li key={item.indicator_id}>
                                                  <strong>{matched?.title || item.indicator_id}:</strong>{' '}
                                                  {item.why_suspicious}
                                                </li>
                                              )
                                            })}
                                          </ul>
                                        </div>
                                      )}

                                      {analysisResult.ai_explanation.contextual_observations.length > 0 && (
                                        <div className="ai-subsection">
                                          <strong className="ai-subsection-title">
                                            AI contextual observations (not verified facts)
                                          </strong>
                                          <ul className="ai-list">
                                            {analysisResult.ai_explanation.contextual_observations.map(obs => (
                                              <li key={obs}>{obs}</li>
                                            ))}
                                          </ul>
                                        </div>
                                      )}

                                      {analysisResult.ai_explanation.recommended_actions.length > 0 && (
                                        <div className="ai-subsection">
                                          <strong className="ai-subsection-title">
                                            AI practical safety tips
                                          </strong>
                                          <ul className="ai-list">
                                            {analysisResult.ai_explanation.recommended_actions.map(tip => (
                                              <li key={tip}>{tip}</li>
                                            ))}
                                          </ul>
                                        </div>
                                      )}

                                      <small className="ai-footnote">
                                        {analysisResult.ai_explanation.uncertainty_and_limitations}{' '}
                                        {analysisResult.ai_explanation.privacy_notice}
                                      </small>
                                    </>
                                  ) : (
                                    <>
                                      <p className="ai-unavailable-note">
                                        {analysisResult.ai_explanation.unavailable_reason ||
                                          'AI explanation is currently unavailable. Deterministic findings above remain active.'}
                                      </p>
                                      <small className="ai-footnote">
                                        {analysisResult.ai_explanation.uncertainty_and_limitations}
                                      </small>
                                    </>
                                  )}
                                </div>
                              )}

                              <h3 className="subheading">Recommended actions</h3>
                              {analysisResult.recommendations.map(item => (
                                <div className="recommendation" key={item}>
                                  <CheckCircle2 size={18} /> {item}
                                </div>
                              ))}

                              <button className="help-button" onClick={() => navigate('help')}>
                                Already affected? Get help <ArrowRight size={17} />
                              </button>
                            </>
                          )
                        })()}
                      </>
                    )}
                </section>
              </div>
            </>
          )}

          {page === 'help' && (
            <>
              <div className="page-heading">
                <div className="module-icon" style={{ background: '#fee2e2', color: '#dc2626' }}>
                  <LifeBuoy size={29} />
                </div>
                <div>
                  <h1>Victim Assistance</h1>
                  <p>Take immediate action if you suspect financial fraud.</p>
                </div>
              </div>

              <section className="emergency">
                <AlertTriangle size={35} />
                <div>
                  <h2>Lost money to a financial scam?</h2>
                  <p>Report the incident immediately. Acting quickly may help limit further losses.</p>
                  <div className="emergency-actions">
                    <a href="tel:1930"><Phone size={19} /> Call 1930</a>
                    <a href="https://cybercrime.gov.in" target="_blank" rel="noreferrer">
                      Report cybercrime <ExternalLink size={17} />
                    </a>
                  </div>
                </div>
              </section>

              <div className="section-heading">
                <div><h2>Immediate recovery steps</h2><p>Follow these steps as soon as possible.</p></div>
              </div>

              <div className="recovery-grid">
                {[
                  ['Contact your bank', 'Use your bank’s official contact details. Report unauthorized transactions and request appropriate account protection.'],
                  ['Report the incident', 'Call the national cybercrime helpline 1930 and submit a report through cybercrime.gov.in.'],
                  ['Preserve evidence', 'Save transaction IDs, screenshots, suspicious messages and relevant communication records.'],
                  ['Secure your accounts', 'Change compromised passwords, review active sessions and enable additional security protections.']
                ].map(([title, description], i) => (
                  <div className="panel recovery-card" key={title}>
                    <div className="step-number">0{i + 1}</div>
                    <h3>{title}</h3>
                    <p>{description}</p>
                  </div>
                ))}
              </div>

              <div className="notice">
                <Info size={20} />
                ScamShield is an assistance tool, not an official fraud-reporting authority. Recovery of funds is not guaranteed.
              </div>
            </>
          )}

          <footer>
            <span><ShieldCheck size={16} /> ScamShield — Protect. Detect. Prevent.</span>
            <span>TechFiesta 2027 • Privacy-First Edition</span>
          </footer>

        </div>
      </main>
    </div>
  )
}

export default App