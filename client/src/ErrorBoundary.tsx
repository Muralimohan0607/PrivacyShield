import React from "react";

type State = {
  hasError: boolean;
  message: string;
};

export class ErrorBoundary extends React.Component<{ children: React.ReactNode }, State> {
  state: State = { hasError: false, message: "" };

  static getDerivedStateFromError(error: Error): State {
    return {
      hasError: true,
      message: error?.message || "Something went wrong while loading PrivacyShield."
    };
  }

  componentDidCatch(error: Error) {
    console.error("App ErrorBoundary caught:", error);
  }

  render() {
    if (this.state.hasError) {
      return (
        <div style={{ padding: "32px 20px", maxWidth: "480px", margin: "40px auto", textAlign: "center" }}>
          <h2 style={{ marginBottom: "8px" }}>Unable to complete that action</h2>
          <p style={{ color: "#93a4bc", fontSize: "14px", marginBottom: "18px" }}>
            Please refresh the app or sign in again to continue.
          </p>
          <button
            type="button"
            className="primary-btn"
            onClick={() => {
              this.setState({ hasError: false, message: "" });
              window.location.reload();
            }}
          >
            Reload PrivacyShield
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}
