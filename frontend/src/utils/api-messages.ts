import type { ApiErrorKind } from '../api/client';

/** Approved, user-facing text for known API failure states. */
export function safeApiMessage(status: number | null, kind: ApiErrorKind): string {
  switch (status) {
    case 400:
      return 'Request could not be processed.';
    case 401:
      return 'The local service rejected the request. Confirm the API address and retry.';
    case 403:
      return 'Access denied by the local service. Confirm the API address and retry.';
    case 404:
      return 'No evidence record was found for this UUID. Verify the identifier and retry.';
    case 409:
      return 'Analysis has not been performed yet for this evidence. The email exists; try again once analysis is available.';
    case 413:
      return 'Uploaded file exceeds the permitted size. Choose a smaller .eml file.';
    case 422:
      return 'Request data is invalid. Check the UUID or file and retry.';
    case 429:
      return 'Too many requests. Wait a moment and retry.';
    case 500:
      return 'Internal server error. Retry, or contact the operator if it persists.';
    case 502:
    case 503:
    case 504:
      return 'Service temporarily unavailable. Retry shortly.';
    default:
      if (kind === 'network') {
        return 'Network error. Confirm the local API is running, then retry.';
      }
      return 'The request could not be completed. Retry, or use a different value.';
  }
}
