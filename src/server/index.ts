import { createVoiceGuardServer } from './app.js';

async function main(): Promise<void> {
  const handle = createVoiceGuardServer();
  const info = await handle.start();
  console.log(
    `[VoiceGuard Relay] Listening on ${info.baseUrl} (verifyTwilioSignature=${handle.config.verifyTwilioSignature})`,
  );
  console.log(`[VoiceGuard Relay] TwiML ConversationRelay webhook: POST ${info.baseUrl}/twiml/voice`);
  console.log(`[VoiceGuard Relay] TwiML Media Streams webhook:     POST ${info.baseUrl}/twiml/media-stream`);
  console.log(`[VoiceGuard Relay] ConversationRelay WebSocket:     ${info.wsBaseUrl}/ws/conversation-relay`);
  console.log(`[VoiceGuard Relay] Media Streams WebSocket:         ${info.wsBaseUrl}/ws/media-stream`);

  let shuttingDown = false;
  const shutdown = async (signal: string): Promise<void> => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`[VoiceGuard Relay] Received ${signal}, shutting down cleanly...`);
    try {
      await handle.close();
      process.exit(0);
    } catch (err) {
      console.error('[VoiceGuard Relay] Error during graceful shutdown:', err);
      process.exit(1);
    }
  };

  process.on('SIGINT', () => void shutdown('SIGINT'));
  process.on('SIGTERM', () => void shutdown('SIGTERM'));
}

void main();
