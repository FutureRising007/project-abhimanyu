import { useEffect, useState } from "react";
import App from "./App";
import { Landing } from "./landing/Landing";
import { routeFor } from "./landing/story";

export function Root() {
  const [route, setRoute] = useState(() => routeFor(window.location.search));
  useEffect(() => {
    const follow = () => setRoute(routeFor(window.location.search));
    window.addEventListener("popstate", follow);
    return () => window.removeEventListener("popstate", follow);
  }, []);
  return route === "landing" ? <Landing /> : <App />;
}
