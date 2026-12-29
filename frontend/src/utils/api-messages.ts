import type { ApiErrorKind } from '../api/client';

/**
 * The only backend detail sentences allowed on screen.
 *
 * Mailbox login failures and Settings key checks use these curated sentences
 * from the backend. Any other server text is treated as technical detail and
 * stays in the logs.
 */
const SAFE_SERVER_DETAIL =
  /^(Only http and https URLs are accepted\.|Add a URL to scan\.|URL is too long\.|URL must not contain spaces or control characters\.|URL has no host name\.|URL host name is not valid\.|URL host name is too long\.|URL port is not valid\.|That URL could not be read\.|Investigation failed\.|The mail server .+|Plaintext IMAP is not supported\. Use IMAPS on port 993\.|The selected folder is not available on this mail server\.|No mailbox is connected\.|The provider rejected that key\. Check the key and try again\.|Remove the existing key before you connect a new one\.|The provider could not be reached to check the key\. Try again shortly\.|That key looks incomplete\. Paste the full key and try again\.|The setting could not be saved\. Try again\.|The settings file could not be read\. Check its permissions and try again\.|That base URL is not valid\. Use an HTTPS URL\.|Add a provider name\.|Add the API key for this provider, then try again\.|The provider is rate limited\. Try again shortly\.|The provider did not return a model list\. Check the base URL and chat completions type\.|The provider did not answer correctly\. Check the base URL and model, then try again\.|That model is not available at this endpoint\. Pick another model\.|That AI provider is not saved\. Reload the page and try again\.|You can save up to 10 AI providers\. Remove one first\.|The provider order is not valid\. Reload the page and try again\.|The investigation did not start\. (The AI service|OTX|VirusTotal|RDAP|the DNS resolver|the location service) (is not configured|rejected its key|is rate limited|could not be reached)\. (Set up the AI provider in Settings and try again\.|Connect a key in Settings and try again\.|Check the key and try again\.|Try again later\.))$/;

/**
 * Record technical failure detail for the operator.
 *
 * The page shows a plain, approved sentence instead. This console line is the
 * only place the raw status and server text appear in the browser.
 */
export function logTechnicalError(context: string, detail?: unknown): void {
  if (detail === undefined || detail === null || detail === '') {
    console.error(`[phishguard] ${context}`);
    return;
  }
  console.error(`[phishguard] ${context}`, detail);
}

/** Approved, user-facing text for known API failure states. */
export function safeApiMessage(
  status: number | null,
  kind: ApiErrorKind,
  serverDetail?: string | null,
): string {
  if (serverDetail && SAFE_SERVER_DETAIL.test(serverDetail.trim())) {
    return serverDetail.trim();
  }
  switch (status) {
    case 400:
      return 'The request could not be processed. Check the details and try again.';
    case 401:
      return 'The local service rejected the request. Check the connection and try again.';
    case 403:
      return 'The local service denied the request. Check the connection and try again.';
    case 404:
      return 'No evidence record was found. Check the reference and try again.';
    case 409:
      return 'Analysis has not been performed yet. Try again in a moment.';
    case 413:
      return 'The file is too large. Choose a smaller .eml file.';
    case 422:
      return 'Some details are not valid. Check them and try again.';
    case 429:
      return 'Too many requests. Wait a moment and try again.';
    case 500:
      return 'Something went wrong on the server. Try again.';
    case 502:
    case 503:
    case 504:
      return 'The service is not available right now. Try again shortly.';
    default:
      if (kind === 'network') {
        return 'Cannot reach the local service. Check that it is running, then try again.';
      }
      return 'The request could not be completed. Try again.';
  }
}
