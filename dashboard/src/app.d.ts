declare global {
  namespace App {
    interface Platform {
      env?: {
        CLOUDECK_API_BASE_URL?: string;
        CLOUDECK_OPERATOR_TOKEN?: string;
      };
    }
  }
}

export {};
