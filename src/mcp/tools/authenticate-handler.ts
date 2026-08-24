import { z } from 'zod';
import { BaseNoAuthToolHandler } from '../base-tool-handler';
import { ToolExecutionContext } from '../base-tool-handler';
import { authenticateParamsSchema } from '../schemas';
import oauthAuth from '../../auth/oauth-auth';
import responseBuilder from '../../utils/response-builder';
import { McpToolResponse } from '../../utils/error-handler';
import { tokenManager } from '../../auth/token-manager';
import config from '../../config/config';

/**
 * Handler for the authenticate tool
 */
export class AuthenticateHandler extends BaseNoAuthToolHandler {
  constructor() {
    super('authenticate');
  }

  /**
   * Define Zod schema
   */
  getSchema(): z.ZodRawShape {
    return {};
  }

  /**
   * Execute the actual processing
   */
  async execute(validatedArgs: any, _context: ToolExecutionContext): Promise<any> {
    this.logDebug('Executing authenticate');

    // Check if already authenticated
    if (oauthAuth.isAuthenticated()) {
      this.logInfo('User is already authenticated');
      return { alreadyAuthenticated: true };
    }

    // Validate parameters (empty object)
    authenticateParamsSchema.parse(validatedArgs);
    
    this.logInfo('Starting authentication flow...');

    try {
      const stats = oauthAuth.getStatistics();
      if (stats.authServerStats.hasActivePromise) {
        return {
          authenticationInProgress: true,
          authUrl: `http://${config.auth.host}:${config.auth.port}/auth/google`
        };
      }

      // Start authentication in background so MCP clients do not abort long-running calls.
      void oauthAuth.initiateAuthorization()
        .then(() => {
          const access = tokenManager.getToken('default-user_access');
          const refresh = tokenManager.getToken('default-user');
          if (!access && !refresh) {
            this.logError('Authentication finished but no tokens captured');
            return;
          }
          this.logInfo('Authentication completed successfully');
        })
        .catch((error) => {
          this.logError('Authentication failed in background flow:', { error } as any);
        });

      return {
        authenticationStarted: true,
        authUrl: `http://${config.auth.host}:${config.auth.port}/auth/google`,
        tokenStorePath: process.env.TOKEN_STORE_PATH || '~/.config/google-calendar-mcp/tokens.json'
      };
    } catch (error) {
      this.logError('Authentication failed:', { error } as any);
      throw error;
    }
  }

  /**
   * Customize success response
   */
  protected createSuccessResponse(result: any, _context: ToolExecutionContext): McpToolResponse {
    if (result.alreadyAuthenticated) {
      return responseBuilder.alreadyAuthenticated();
    }
    
    if (result.authenticationCompleted) {
      return responseBuilder.success({
        message: 'Authentication completed successfully',
        authenticated: true
      });
    }

    if (result.authenticationInProgress) {
      return responseBuilder.success({
        message: 'Authentication is already in progress. Complete it in browser, then rerun authenticate or call calendar tools.',
        authUrl: result.authUrl
      });
    }

    if (result.authenticationStarted) {
      return responseBuilder.success({
        message: 'Authentication flow started. Complete it in browser, then rerun authenticate or call calendar tools.',
        authUrl: result.authUrl
      });
    }
    
    return responseBuilder.processStarted(
      'Google Calendar Authentication',
      'Please complete authentication in your browser.'
    );
  }
}
