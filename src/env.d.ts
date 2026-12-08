/// <reference types="astro/client" />

declare namespace App {
  interface Locals {
    /** 언어별 URL 이 있는 페이지에서만 설정: <T> 가 이 언어 하나만 렌더한다 */
    pageLang?: 'ko' | 'en';
  }
}
