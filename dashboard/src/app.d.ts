declare global {
  namespace App {
    interface Platform {
      env?: {
        CLOUDECK_ACCESS_AUD?: string;
        CLOUDECK_ACCESS_EMAIL?: string;
        CLOUDECK_ACCESS_TEAM_DOMAIN?: string;
        CLOUDECK_API?: { fetch(request: Request): Promise<Response> };
        CLOUDECK_API_BASE_URL?: string;
        CLOUDECK_OPERATOR_TOKEN?: string;
        VAST_API_KEY?: string;
      };
    }
  }
}

export {};
