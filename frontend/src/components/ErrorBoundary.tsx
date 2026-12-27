import React from "react";

type Props = { children: React.ReactNode };
type State = { error: Error | null };

// Last-resort guard: a render error anywhere in the tree shows a readable panel
// instead of unmounting the whole React root to a blank white page (which would
// kill the live demo). Pairs with the backend empty-slice fix + api normalizeReport.
export class ErrorBoundary extends React.Component<Props, State> {
  state: State = { error: null };

  static getDerivedStateFromError(error: Error): State {
    return { error };
  }

  componentDidCatch(error: Error, info: React.ErrorInfo) {
    console.error("console render error:", error, info);
  }

  render() {
    if (this.state.error) {
      return (
        <main className="notice">
          <h1>The console hit an error</h1>
          <p>The scan itself is not affected. Reload the page to try again.</p>
          <pre>{this.state.error.message}</pre>
        </main>
      );
    }
    return this.props.children;
  }
}
