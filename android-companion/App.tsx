import { useState } from 'react';
import {
  ActivityIndicator,
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  View,
} from 'react-native';
import { StatusBar } from 'expo-status-bar';
import * as DocumentPicker from 'expo-document-picker';
import {
  MobileWalletProvider,
  createSolanaDevnet,
  useMobileWallet,
} from '@wallet-ui/react-native-kit';
import {
  scanPickedFile,
  buildAttestationMessage,
  exportReport,
  bytesToHex,
} from './src/scanner-adapter';
import type { ShipCheckReport } from '../core/scanner';

type PickKind = 'project' | 'apk';

function truncateAddress(address: string): string {
  return address.length > 14 ? `${address.slice(0, 6)}…${address.slice(-6)}` : address;
}

function Companion() {
  const wallet = useMobileWallet();
  const [report, setReport] = useState<ShipCheckReport | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [signatureHex, setSignatureHex] = useState<string | null>(null);
  const [attestedDigest, setAttestedDigest] = useState<string | null>(null);

  const fail = (e: unknown) => {
    setError(e instanceof Error ? e.message : String(e));
  };

  const pick = async (kind: PickKind) => {
    setError(null);
    setBusy(true);
    try {
      const picked = await DocumentPicker.getDocumentAsync({
        type:
          kind === 'apk'
            ? ['application/vnd.android.package-archive', 'application/octet-stream']
            : ['application/zip'],
        copyToCacheDirectory: true,
        multiple: false,
      });
      if (picked.canceled || !picked.assets?.length) return;
      const asset = picked.assets[0];
      const result = await scanPickedFile(asset.uri, asset.name);
      setReport(result);
      setSignatureHex(null);
      setAttestedDigest(null);
    } catch (e) {
      fail(e);
    } finally {
      setBusy(false);
    }
  };

  const connect = async () => {
    setError(null);
    try {
      await wallet.connect();
    } catch (e) {
      fail(e);
    }
  };

  const signDigest = async () => {
    if (!report) return;
    setError(null);
    setBusy(true);
    try {
      const { bytes } = buildAttestationMessage(report);
      const signed = await wallet.signMessage(bytes);
      setSignatureHex(bytesToHex(signed as Uint8Array));
      setAttestedDigest(report.digest);
    } catch (e) {
      fail(e);
    } finally {
      setBusy(false);
    }
  };

  const share = async () => {
    if (!report) return;
    setError(null);
    try {
      await exportReport(
        report,
        signatureHex && attestedDigest === report.digest && wallet.account
          ? {
              digest: report.digest,
              signatureHex,
              walletAddress: String(wallet.account.address),
            }
          : undefined,
      );
    } catch (e) {
      fail(e);
    }
  };

  const s = report?.summary;
  const attested = Boolean(signatureHex && attestedDigest === report?.digest);

  return (
    <ScrollView contentContainerStyle={styles.container}>
      <Text style={styles.title}>Seeker ShipCheck</Text>
      <Text style={styles.subtitle}>
        Pre-submission checks for Seeker dApps, running the same scanner core as the desktop CLI.
        Static heuristics only — always also run the official release check and test on device.
      </Text>

      <View style={styles.card}>
        <Text style={styles.cardTitle}>Wallet (Seed Vault via MWA)</Text>
        {wallet.account ? (
          <>
            <Text selectable>Connected: {truncateAddress(String(wallet.account.address))}</Text>
            <Text style={styles.muted}>
              Used only to sign the report digest on your request. ShipCheck never asks for keys
              or seed phrases.
            </Text>
          </>
        ) : (
          <>
            <Text style={styles.muted}>
              Connect to attest a report digest with your wallet signature. Connecting never moves funds.
            </Text>
            <Pressable style={styles.button} onPress={connect}>
              <Text style={styles.buttonText}>Connect wallet</Text>
            </Pressable>
          </>
        )}
      </View>

      <View style={styles.card}>
        <Text style={styles.cardTitle}>Scan</Text>
        <Text style={styles.muted}>
          Project ZIP: your exported Expo/RN project (top folder is handled). Large archives are
          capped (2000 files, 1 MB per text file, like the CLI). APK: structure, signature, and
          arm64 checks run on device; binary-manifest checks need aapt, so they are reported as
          not inspected here — use the desktop CLI for those.
        </Text>
        <View style={styles.row}>
          <Pressable style={[styles.button, styles.flex]} onPress={() => pick('project')} disabled={busy}>
            <Text style={styles.buttonText}>Import project ZIP</Text>
          </Pressable>
          <Pressable style={[styles.button, styles.flex]} onPress={() => pick('apk')} disabled={busy}>
            <Text style={styles.buttonText}>Import APK</Text>
          </Pressable>
        </View>
        {busy ? <ActivityIndicator style={styles.spinner} /> : null}
        {error ? <Text style={styles.error}>{error}</Text> : null}
      </View>

      {report && s ? (
        <View style={styles.card}>
          <Text style={styles.cardTitle}>Report — {report.root}</Text>
          <Text>
            {s.errors} error(s) · {s.warnings} warning(s) · {s.infos} info(s) ·{' '}
            {s.filesScanned} file(s) scanned
          </Text>
          <Text selectable style={styles.digest}>
            digest {report.digest}
          </Text>

          {report.findings.length === 0 ? (
            <Text style={styles.ok}>No findings. Still run the official release check and on-device tests.</Text>
          ) : (
            report.findings.map((f, i) => (
              <Text
                key={`${f.id}-${i}`}
                style={[
                  styles.finding,
                  f.severity === 'error' && styles.findingError,
                  f.severity === 'warn' && styles.findingWarn,
                ]}
              >
                [{f.severity.toUpperCase()}] {f.id}
                {f.file ? ` (${f.file}${f.line ? ':' + f.line : ''})` : ''} — {f.message}
              </Text>
            ))
          )}

          <View style={styles.row}>
            <Pressable
              style={[styles.button, styles.flex, (!wallet.account || busy) && styles.buttonDisabled]}
              onPress={signDigest}
              disabled={!wallet.account || busy}
            >
              <Text style={styles.buttonText}>Sign digest with wallet</Text>
            </Pressable>
            <Pressable style={[styles.button, styles.flex]} onPress={share}>
              <Text style={styles.buttonText}>Export report JSON</Text>
            </Pressable>
          </View>
          {attested && signatureHex ? (
            <Text selectable style={styles.muted}>
              Signed for digest {attestedDigest?.slice(0, 12)}… sig {signatureHex.slice(0, 24)}…
              (full signature included in the exported JSON)
            </Text>
          ) : null}
        </View>
      ) : null}

      <StatusBar style="dark" />
    </ScrollView>
  );
}

export default function App() {
  return (
    <MobileWalletProvider
      cluster={createSolanaDevnet()}
      identity={{
        name: 'Seeker ShipCheck',
        // Production identity home: www.caledren.com, served by GitHub
        // Pages from this repo's root (index.html + .well-known/
        // assetlinks.json + favicon.png). The assetlinks file binds this
        // origin to the release signing certificate fingerprint. DNS:
        // www CNAME -> ss1738.github.io (see site/README.md).
        uri: 'https://www.caledren.com/',
        // MWA identity icons are relative to `uri` (wallets resolve them
        // against it). Measured 2026-12-20: an absolute icon URL made the
        // Mock Wallet answer authorize with an instant error and close the
        // session; the relative form connects (session-verified).
        icon: 'favicon.png',
      }}
    >
      <Companion />
    </MobileWalletProvider>
  );
}

const styles = StyleSheet.create({
  container: { padding: 20, paddingTop: 56, gap: 16 },
  title: { fontSize: 28, fontWeight: '700' },
  subtitle: { fontSize: 15, lineHeight: 21 },
  card: {
    borderWidth: 1,
    borderColor: '#d7dde5',
    borderRadius: 12,
    padding: 14,
    gap: 10,
    backgroundColor: '#ffffff',
  },
  cardTitle: { fontSize: 17, fontWeight: '600' },
  muted: { color: '#55606c', lineHeight: 19 },
  error: { color: '#b00020', lineHeight: 19 },
  ok: { color: '#146c2e', lineHeight: 19 },
  digest: { fontFamily: 'monospace', fontSize: 12 },
  finding: { lineHeight: 19 },
  findingError: { color: '#b00020' },
  findingWarn: { color: '#7a5200' },
  row: { flexDirection: 'row', gap: 10 },
  flex: { flex: 1 },
  button: {
    backgroundColor: '#14532d',
    borderRadius: 10,
    paddingVertical: 12,
    paddingHorizontal: 10,
    alignItems: 'center',
  },
  buttonDisabled: { backgroundColor: '#9db3a4' },
  buttonText: { color: '#ffffff', fontWeight: '600', textAlign: 'center' },
  spinner: { marginVertical: 4 },
});
