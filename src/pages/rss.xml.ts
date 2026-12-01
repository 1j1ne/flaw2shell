/** 영어 RSS 피드 (기본 언어) */
import type { APIRoute } from 'astro';
import { rssResponse } from '../lib/feeds';

export const GET: APIRoute = () => rssResponse('en');
