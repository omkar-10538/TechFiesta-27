import type { AnalysisResponse, ApiErrorPayload } from '../types/analysis'

const RAW_BASE_URL = (import.meta.env.VITE_API_BASE_URL as string | undefined) ?? 'http://127.0.0.1:8000'
const API_BASE_URL = RAW_BASE_URL.replace(/\/$/, '')

export class ApiError extends Error {
  readonly status?: number

  constructor(message: string, status?: number) {
    super(message)
    this.name = 'ApiError'
    this.status = status
  }
}

async function postAnalysis(
  path: string,
  body: Record<string, unknown>,
  defaultValidationMessage: string,
  signal?: AbortSignal,
): Promise<AnalysisResponse> {
  let response: Response

  try {
    response = await fetch(`${API_BASE_URL}${path}`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify(body),
      signal,
    })
  } catch (error) {
    if (error instanceof DOMException && error.name === 'AbortError') {
      throw error
    }
    throw new ApiError(
      'Unable to reach the ScamShield analysis server. Ensure the backend is running and try again.',
    )
  }

  let data: unknown
  try {
    data = await response.json()
  } catch {
    data = null
  }

  if (!response.ok) {
    const payload = (data && typeof data === 'object' ? data : null) as ApiErrorPayload | null
    const detailMessage = payload?.details?.[0]?.message
    const fallbackMessage =
      response.status === 422
        ? defaultValidationMessage
        : 'The analysis server could not process this request.'
    throw new ApiError(detailMessage || payload?.message || fallbackMessage, response.status)
  }

  return data as AnalysisResponse
}

export async function analyzeMessage(
  message: string,
  signal?: AbortSignal,
): Promise<AnalysisResponse> {
  return postAnalysis(
    '/api/v1/analyze/message',
    { message },
    'Please enter a valid message (between 1 and 5,000 characters).',
    signal,
  )
}

export async function analyzeUrl(
  url: string,
  signal?: AbortSignal,
): Promise<AnalysisResponse> {
  return postAnalysis(
    '/api/v1/analyze/url',
    { url },
    'Please enter a valid HTTP or HTTPS URL (e.g., https://example.com).',
    signal,
  )
}

export async function analyzeUpi(
  uri: string,
  signal?: AbortSignal,
): Promise<AnalysisResponse> {
  return postAnalysis(
    '/api/v1/analyze/upi',
    { uri },
    "Please enter a valid UPI URI starting with 'upi://' or a UPI ID like 'name@bank'.",
    signal,
  )
}

export async function analyzePhone(
  phoneNumber: string,
  callerDescription: string,
  countryCode = 'IN',
  signal?: AbortSignal,
): Promise<AnalysisResponse> {
  return postAnalysis(
    '/api/v1/analyze/phone',
    {
      phone_number: phoneNumber,
      country_code: countryCode || 'IN',
      caller_description: callerDescription,
    },
    'Please enter a valid phone number (up to 64 characters) and optional caller description.',
    signal,
  )
}

export async function analyzeInvestment(
  investmentOffer: string,
  platform?: string,
  claimedCompany?: string,
  signal?: AbortSignal,
): Promise<AnalysisResponse> {
  return postAnalysis(
    '/api/v1/analyze/investment',
    {
      investment_offer: investmentOffer,
      platform: platform?.trim() || null,
      claimed_company: claimedCompany?.trim() || null,
    },
    'Please enter a valid investment offer (between 1 and 5,000 characters).',
    signal,
  )
}

export async function analyzeQrImage(
  file: File,
  signal?: AbortSignal,
): Promise<AnalysisResponse> {
  const formData = new FormData()
  formData.append('file', file)

  let response: Response
  try {
    response = await fetch(`${API_BASE_URL}/api/v1/analyze/qr`, {
      method: 'POST',
      headers: {
        Accept: 'application/json',
      },
      body: formData,
      signal,
    })
  } catch (error) {
    if (error instanceof DOMException && error.name === 'AbortError') {
      throw error
    }
    throw new ApiError(
      'Unable to reach the ScamShield analysis server. Ensure the backend is running and try again.',
    )
  }

  let data: unknown
  try {
    data = await response.json()
  } catch {
    data = null
  }

  if (!response.ok) {
    const payload = (data && typeof data === 'object' ? data : null) as ApiErrorPayload | null
    const detailMessage = payload?.details?.[0]?.message
    const fallbackMessage =
      response.status === 413
        ? 'Image file exceeds the 5 MB limit.'
        : response.status === 415
          ? 'Unsupported image format. Please upload a PNG or JPEG image.'
          : 'Could not decode a readable QR code from this image.'
    throw new ApiError(detailMessage || payload?.message || fallbackMessage, response.status)
  }

  return data as AnalysisResponse
}
