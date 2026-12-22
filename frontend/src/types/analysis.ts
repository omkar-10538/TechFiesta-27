export type RiskLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL'

export interface Indicator {
  id: string
  category: string
  title: string
  severity: RiskLevel
  weight: number
  description: string
  evidence: string[]
  language?: string | null
}

export interface ExtractedUrl {
  url: string
  defanged_url: string
  domain: string
  flags: string[]
}

export interface ExtractedPhone {
  display: string
  is_valid_format: boolean
  region?: string | null
  flags: string[]
}

export interface ScoreBreakdown {
  base_score: number
  combination_bonus: number
  raw_total: number
  final_score: number
  distinct_categories: string[]
}

export interface UrlMetadata {
  defanged_url: string
  scheme: string
  hostname: string
  decoded_hostname?: string | null
  registered_domain: string
  subdomain: string
  port?: number | null
  query_param_keys: string[]
  flags: string[]
}

export interface QrMetadata {
  decoded_content: string
  content_type: 'upi_uri' | 'url' | 'text'
  qr_format: string
  image_format: string
  image_dimensions: string
  multiple_codes_detected: boolean
}

export interface UpiMetadata {
  uri_scheme: string
  payee_vpa?: string | null
  payee_name?: string | null
  amount?: string | null
  currency?: string | null
  transaction_note?: string | null
  transaction_ref?: string | null
  merchant_code?: string | null
  mode?: string | null
  is_valid_structure: boolean
  identity_note: string
}

export interface PhoneMetadata {
  raw_input: string
  e164?: string | null
  international_format?: string | null
  national_format?: string | null
  is_valid_number: boolean
  is_possible_number: boolean
  country_code?: number | null
  region_code?: string | null
  country_or_region?: string | null
  number_type: string
  carrier_name?: string | null
  is_indian_number: boolean
  is_international: boolean
  identity_note: string
}

export interface AiIndicatorExplanation {
  indicator_id: string
  why_suspicious: string
}

export interface AiExplanation {
  status: 'available' | 'unavailable'
  model?: string | null
  summary_explanation: string
  indicator_explanations: AiIndicatorExplanation[]
  contextual_observations: string[]
  recommended_actions: string[]
  uncertainty_and_limitations: string
  unavailable_reason?: string | null
  privacy_notice: string
}

export interface AnalysisResponse {
  risk_score: number
  risk_level: RiskLevel
  summary: string
  indicators: Indicator[]
  recommendations: string[]
  analysis_method: string
  extracted_urls: ExtractedUrl[]
  extracted_phone_numbers: ExtractedPhone[]
  url_metadata?: UrlMetadata | null
  qr_metadata?: QrMetadata | null
  upi_metadata?: UpiMetadata | null
  phone_metadata?: PhoneMetadata | null
  score_breakdown?: ScoreBreakdown | null
  ai_explanation?: AiExplanation | null
  disclaimer: string
}

export type MessageAnalysisResponse = AnalysisResponse

export interface ApiErrorDetail {
  field?: string | null
  message: string
}

export interface ApiErrorPayload {
  error?: string
  message?: string
  details?: ApiErrorDetail[]
}
