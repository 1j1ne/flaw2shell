/** 한국어 RSS 피드 */
import type { APIRoute } from 'astro';
import { rssResponse } from '../../lib/feeds';

export const GET: APIRoute = () => rssResponse('ko');
