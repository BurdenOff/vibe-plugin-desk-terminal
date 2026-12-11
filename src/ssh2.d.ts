/**
 * The part of `ssh2` 1.17.0 this plugin and its tests use. `@types/ssh2`
 * pins `@types/node` 18, which conflicts with Bun's own Node types, so the
 * few signatures are declared here, checked against the library's source.
 */
declare module "ssh2" {
  import type { Duplex } from "node:stream";

  export interface ClientChannel extends Duplex {
    stderr: Duplex;
    close(): void;
  }

  export interface PseudoTtyOptions {
    term?: string;
    cols?: number;
    rows?: number;
  }

  export interface ConnectConfig {
    host: string;
    port: number;
    username: string;
    password?: string;
    privateKey?: string | Buffer;
    passphrase?: string;
    readyTimeout?: number;
    keepaliveInterval?: number;
    /** Called with the server's raw public key; return true to accept it. */
    hostVerifier?: (key: Buffer) => boolean;
    tryKeyboard?: boolean;
    agent?: string;
    agentForward?: boolean;
    authHandler?: Array<"password" | "publickey">;
    /**
     * A connected (or connecting) stream to use instead of opening one from
     * `host` and `port`; a `net.Socket` that is still connecting is waited for.
     */
    sock?: Duplex;
  }

  export interface TcpConnectionDetails {
    destIP: string;
    destPort: number;
    srcIP: string;
    srcPort: number;
  }

  export class Client {
    constructor();
    connect(config: ConnectConfig): this;
    shell(
      window: PseudoTtyOptions,
      callback: (err: Error | undefined, channel: ClientChannel) => void,
    ): boolean;
    end(): this;
    destroy(): this;
    on(event: "ready" | "close" | "end", listener: () => void): this;
    on(event: "error", listener: (err: Error) => void): this;
    on(
      event: "tcp connection",
      listener: (
        details: TcpConnectionDetails,
        accept: () => ClientChannel,
        reject: () => void,
      ) => void,
    ): this;
    on(
      event: "x11",
      listener: (
        details: unknown,
        accept: () => ClientChannel,
        reject: () => void,
      ) => void,
    ): this;
    once(event: "ready" | "close", listener: () => void): this;
    once(event: "error", listener: (err: Error) => void): this;
  }

  export interface ParsedKey {
    getPublicSSH(): Buffer;
  }

  export interface ServerChannel extends Duplex {
    exit(code: number): void;
    close(): void;
  }

  export interface Session {
    on(
      event: "pty",
      listener: (accept: (() => void) | undefined) => void,
    ): this;
    on(event: "shell", listener: (accept: () => ServerChannel) => void): this;
    on(
      event: "auth-agent" | "x11",
      listener: (
        accept: (() => void) | undefined,
        reject: (() => void) | undefined,
      ) => void,
    ): this;
  }

  export interface AuthContext {
    method: string;
    username: string;
    password?: string;
    accept(): void;
    reject(methods?: string[]): void;
  }

  export interface ServerConnection {
    on(event: "authentication", listener: (ctx: AuthContext) => void): this;
    on(event: "ready" | "close" | "end", listener: () => void): this;
    on(event: "error", listener: (err: Error) => void): this;
    on(
      event: "session",
      listener: (accept: () => Session, reject: () => void) => void,
    ): this;
    forwardOut(
      boundAddr: string,
      boundPort: number,
      remoteAddr: string,
      remotePort: number,
      callback: (err: Error | undefined, channel: ServerChannel) => void,
    ): this;
    end(): this;
  }

  export class Server {
    constructor(
      config: { hostKeys: Array<string | Buffer> },
      listener: (client: ServerConnection) => void,
    );
    listen(port: number, host: string, callback: () => void): this;
    address(): { port: number } | string | null;
    close(callback?: () => void): this;
  }

  export const utils: {
    generateKeyPairSync(type: "ed25519"): { private: string; public: string };
    parseKey(data: string | Buffer): ParsedKey | Error;
  };
}
