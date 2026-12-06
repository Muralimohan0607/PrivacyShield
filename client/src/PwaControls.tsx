import { useEffect, useState } from "react";
import { Download, Monitor, Smartphone, WifiOff, X } from "lucide-react";

interface BeforeInstallPromptEvent extends Event {
  prompt: () => Promise<void>;
  userChoice: Promise<{ outcome: "accepted" | "dismissed"; platform: string }>;
}

export function usePWAInstall() {
  const [deferredPrompt, setDeferredPrompt] = useState<BeforeInstallPromptEvent | null>(null);
  const [isInstalled, setIsInstalled] = useState(false);
  const [isIOS, setIsIOS] = useState(false);

  useEffect(() => {
    if (typeof window === "undefined") return;

    const isStandalone =
      window.matchMedia("(display-mode: standalone)").matches ||
      (window.navigator as unknown as { standalone?: boolean }).standalone === true;
    setIsInstalled(isStandalone);

    const ua = window.navigator.userAgent.toLowerCase();
    setIsIOS(/iphone|ipad|ipod/.test(ua));

    const handleBeforeInstallPrompt = (e: Event) => {
      e.preventDefault();
      setDeferredPrompt(e as BeforeInstallPromptEvent);
    };

    const handleAppInstalled = () => {
      setIsInstalled(true);
      setDeferredPrompt(null);
    };

    window.addEventListener("beforeinstallprompt", handleBeforeInstallPrompt);
    window.addEventListener("appinstalled", handleAppInstalled);

    return () => {
      window.removeEventListener("beforeinstallprompt", handleBeforeInstallPrompt);
      window.removeEventListener("appinstalled", handleAppInstalled);
    };
  }, []);

  const install = async () => {
    if (!deferredPrompt) return false;
    await deferredPrompt.prompt();
    const { outcome } = await deferredPrompt.userChoice;
    if (outcome === "accepted") {
      setIsInstalled(true);
      setDeferredPrompt(null);
      return true;
    }
    return false;
  };

  return {
    isInstallable: Boolean(deferredPrompt),
    isInstalled,
    isIOS,
    install
  };
}

export function PWAInstallButton({ compact = false }: { compact?: boolean }) {
  const { isInstallable, isInstalled, isIOS, install } = usePWAInstall();
  const [showGuide, setShowGuide] = useState(false);

  if (isInstalled) {
    return null;
  }

  if (isInstallable) {
    return (
      <button
        type="button"
        className={compact ? "pwa-install-btn compact" : "pwa-install-btn"}
        onClick={install}
      >
        <Download size={15} />
        <span>Install App</span>
      </button>
    );
  }

  if (isIOS) {
    return (
      <>
        <button
          type="button"
          className={compact ? "pwa-install-btn compact" : "pwa-install-btn"}
          onClick={() => setShowGuide(true)}
        >
          <Smartphone size={15} />
          <span>Install on iOS</span>
        </button>

        {showGuide && (
          <div className="sheet-backdrop" onClick={() => setShowGuide(false)}>
            <div className="bottom-sheet pwa-guide-modal" onClick={e => e.stopPropagation()}>
              <div className="sheet-head">
                <div>
                  <h3>Install on iPhone / iPad</h3>
                  <p className="subtext">Add PrivacyShield to your Home Screen to launch it by name.</p>
                </div>
                <button
                  type="button"
                  className="icon-touch-btn"
                  aria-label="Close install guide"
                  onClick={() => setShowGuide(false)}
                >
                  <X size={20} />
                </button>
              </div>
              <div className="sheet-body">
                <p className="subtext">
                  1. Tap the <strong>Share</strong> button in Safari&apos;s toolbar.
                </p>
                <p className="subtext">
                  2. Scroll down and tap <strong>Add to Home Screen</strong>.
                </p>
                <p className="subtext">
                  3. Tap <strong>Add</strong> — then search or tap <strong>PrivacyShield</strong> directly.
                </p>
              </div>
              <div className="sheet-footer">
                <button type="button" className="primary-btn full" onClick={() => setShowGuide(false)}>
                  Got it
                </button>
              </div>
            </div>
          </div>
        )}
      </>
    );
  }

  if (!compact) {
    return (
      <>
        <button
          type="button"
          className="pwa-install-btn"
          onClick={() => setShowGuide(true)}
        >
          <Monitor size={15} />
          <span>Launch by Name (PC App)</span>
        </button>

        {showGuide && (
          <div className="sheet-backdrop" onClick={() => setShowGuide(false)}>
            <div className="bottom-sheet pwa-guide-modal" onClick={e => e.stopPropagation()}>
              <div className="sheet-head">
                <div>
                  <h3>Launch PrivacyShield Without a Link</h3>
                  <p className="subtext">Install once so typing &quot;PrivacyShield&quot; on Windows or Mac opens the app automatically.</p>
                </div>
                <button
                  type="button"
                  className="icon-touch-btn"
                  aria-label="Close desktop install guide"
                  onClick={() => setShowGuide(false)}
                >
                  <X size={20} />
                </button>
              </div>
              <div className="sheet-body">
                <p className="subtext">
                  1. Open PrivacyShield in a full <strong>Chrome</strong> or <strong>Microsoft Edge</strong> browser tab.
                </p>
                <p className="subtext">
                  2. Click the <strong>Install</strong> icon in the address bar (or menu → <strong>Cast, save, and share → Install page as app</strong>).
                </p>
                <p className="subtext">
                  3. Once installed, press the <strong>Windows key</strong>, type <strong>PrivacyShield</strong>, and press Enter — no URL needed.
                </p>
              </div>
              <div className="sheet-footer">
                <button type="button" className="primary-btn full" onClick={() => setShowGuide(false)}>
                  Got it
                </button>
              </div>
            </div>
          </div>
        )}
      </>
    );
  }

  return null;
}

export function useOnlineStatus() {
  const [isOnline, setIsOnline] = useState(
    typeof navigator !== "undefined" ? navigator.onLine : true
  );

  useEffect(() => {
    if (typeof window === "undefined") return;
    const handleOnline = () => setIsOnline(true);
    const handleOffline = () => setIsOnline(false);

    window.addEventListener("online", handleOnline);
    window.addEventListener("offline", handleOffline);
    return () => {
      window.removeEventListener("online", handleOnline);
      window.removeEventListener("offline", handleOffline);
    };
  }, []);

  return isOnline;
}

export function OfflineIndicator() {
  const isOnline = useOnlineStatus();
  if (isOnline) return null;

  return (
    <div className="offline-banner" role="status" aria-live="polite">
      <WifiOff size={14} />
      <span>Offline Mode — Local Vault, Password Checker, Privacy Audit, Quizzes &amp; Cached Knowledge Base remain available.</span>
    </div>
  );
}
