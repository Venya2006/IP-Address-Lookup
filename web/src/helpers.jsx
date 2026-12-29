import { isValidElement } from 'react';

// Empty when not set, so requests go to /api on the same address. A trailing slash is removed.
const API_URL = (import.meta.env.VITE_API_URL || '').replace(/\/+$/, '');

// Patterns to check that the typed text looks like an IP, so bad input never reaches the server.
const IPV4_PATTERN = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;

// IPv6 may only contain hex digits, colons and dots.
const IPV6_CHARACTERS = /^[0-9a-fA-F:.]+$/;


export function looksLikeIp(text) {
  if (IPV4_PATTERN.test(text)) return true;
  const partCount = text.split(':').length;
  return text.includes(':') && IPV6_CHARACTERS.test(text) && partCount >= 3 && partCount <= 8;
}
// A domain name such as google.com or news.bbc.co.uk.
const DOMAIN_PATTERN = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,63}|xn--[a-z0-9-]+)$/i;

export const looksLikeDomain = (text) => DOMAIN_PATTERN.test(text);

export const isEmpty = (value) =>
  value === null || value === undefined || value === '' || (Array.isArray(value) && value.length === 0);

export function formatValue(value) {
  if (isEmpty(value)) return <div className="muted">—</div>;
  if (typeof value === 'boolean') {
    return <div className={`pill ${value ? 'pyes' : 'pno'}`}>{value ? 'Yes' : 'No'}</div>;
  }
  if (Array.isArray(value)) return value.join(', ');
  if (isValidElement(value)) return value; // already something React can draw, such as a link
  return String(value);
}

export function formatDate(isoText) {
  if (!isoText) return null;
  const date = new Date(isoText);
  if (Number.isNaN(date.getTime())) return isoText; // not a date: show it unchanged
  return date.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
}

export function addressTypes(report) {
  const specialTypes = [
    report.is_loopback && 'Loopback',
    report.is_multicast && 'Multicast',
    report.is_reserved && 'Reserved',
  ].filter(Boolean); 
  if (specialTypes.length) return specialTypes;
  if (report.is_private) return ['Private'];
  return [report.is_global ? 'Public' : 'Not public'];
}

export async function callApi(path, method = 'GET', body) {
  let response;
  // fetch fails only when the server cannot be reached.
  try {
    response = await fetch(`${API_URL}${path}`, {
      method,
      headers: body ? { 'Content-Type': 'application/json' } : undefined,
      body: body ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw new Error('Could not reach the API. Make sure the Python server is running on port 5000.');
  }

  const result = await response.json().catch(() => null);

  if (!response.ok || result === null) {
    throw new Error(result?.error || 'Could not reach the API. Make sure the Python server is running.');
  }
  return result;
}