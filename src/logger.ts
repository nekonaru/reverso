/** Minimal structured logger used by CLI commands that opt in with --log json. */
export interface Logger {
  info(message: string, fields?: Record<string, unknown>): void;
  error(message: string, fields?: Record<string, unknown>): void;
}

export function createLogger(json: boolean): Logger {
  const emit = (level: string, message: string, fields: Record<string, unknown>): void => {
    if (json) {
      process.stderr.write(JSON.stringify({ level, time: new Date().toISOString(), message, ...fields }) + "\n");
      return;
    }
    const suffix = Object.keys(fields).length > 0 ? ` ${JSON.stringify(fields)}` : "";
    process.stderr.write(`${level.toUpperCase()} ${message}${suffix}\n`);
  };
  return {
    info: (message, fields = {}) => emit("info", message, fields),
    error: (message, fields = {}) => emit("error", message, fields),
  };
}
