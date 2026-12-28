import { useEffect, useRef, useState } from "react";
import { PRODUCT } from "../brand";
import { Breach } from "../loading/Breach";
import { Mark } from "../loading/Mark";
import { DEMO_REPORT } from "../demo";
import { isLiveConfigured } from "../api";
import { Backdrop } from "./backdrop";
import { stageAt } from "./story";
import { SoundToggle } from "../components/SoundToggle";
import "./landing.css";

const finding = (type: string) => DEMO_REPORT.findings.find((f) => f.type === type)!;
const sqli = finding("sqli-auth-bypass");
const dependency = finding("dependency-vuln");
// Only the body lines matter here. The console shows the full recorded exchange.
const bodyOf = (message = "") => message.split("\n\n").slice(1).join("\n\n") || message;
const [requestLine] = (sqli.evidence.request ?? "").split("\n");
const [statusLine] = (sqli.evidence.response ?? "").split("\n");

function DemoLink() {
  return <a className="cta" href="?demo">Open the demo scan</a>;
}

// Shown only when a backend is configured: starts the real provide-a-target + authorize flow.
function StartLink({ primary = false }: { primary?: boolean }) {
  return <a className={primary ? "cta" : "more"} href="?start">Start a scan</a>;
}

const SEEN = "abhimanyu-intro";
// Storage can be blocked. The intro then plays on every visit, which is harmless.
const introSeen = () => { try { return sessionStorage.getItem(SEEN) !== null; } catch { return false; } };
const markSeen = () => { try { sessionStorage.setItem(SEEN, "1"); } catch { /* see above */ } };

export function Landing() {
  // Once per tab, and never for people who asked for less motion.
  const [intro, setIntro] = useState(() => !introSeen() && !matchMedia("(prefers-reduced-motion: reduce)").matches);
  const canvas = useRef<HTMLCanvasElement>(null);
  const story = useRef<HTMLElement>(null);

  useEffect(() => {
    let web: Backdrop;
    try {
      web = new Backdrop(canvas.current!);
    } catch (e) {
      console.error("3D web unavailable:", e); // the page reads fine without it
      return;
    }
    const texts = [...story.current!.querySelectorAll("section > div")];
    const follow = () => web.goTo(stageAt(texts.map((t) => t.getBoundingClientRect()), window.innerHeight));
    follow();
    window.addEventListener("scroll", follow, { passive: true });
    window.addEventListener("resize", follow);
    return () => {
      window.removeEventListener("scroll", follow);
      window.removeEventListener("resize", follow);
      web.destroy();
    };
  }, []);

  return (<>
    {intro && <Breach ready label="" onDone={() => { markSeen(); setIntro(false); }} />}
    <div className="landing">
      <canvas ref={canvas} aria-hidden="true" />
      <header>
        <a className="name" href="./"><Mark />{PRODUCT}</a>
        <SoundToggle compact />
        {isLiveConfigured && <a href="?start">Start a scan</a>}
        <a href="?demo">Demo scan</a>
      </header>
      <main ref={story}>
        <section id="top">
          <div>
            <h1>Abhimanyu breaks into your app. Proof decides what counts.</h1>
            <p>
              An autonomous red-team swarm, named after the young warrior who broke into the Chakravyuha, a turning formation
              of seven rings. Its AI agents attack a site you are authorized to test. A finding is confirmed only when a separate
              check, with no AI in it, sees the exploit work.
            </p>
            <div className="links">
              {isLiveConfigured ? <StartLink primary /> : <DemoLink />}
              <a className="more" href="#probe">See how it works</a>
            </div>
          </div>
        </section>
        <section id="probe">
          <div>
            <h2>Every thread is one attack</h2>
            <p>
              50 attack modules march in seven squads, as many as the rings of the Chakravyuha. Some run fixed checks. The AI
              agents choose each request from what the target just answered.
            </p>
          </div>
        </section>
        <section id="break">
          <div>
            <h2>When an exploit works, the thread burns</h2>
            <p>Here an agent signs in as the admin without knowing the password. The email field accepts
              database code, so one line gets in.</p>
            <pre tabIndex={0}>{requestLine}{"\n"}{bodyOf(sqli.evidence.request)}</pre>
            <pre tabIndex={0}>{statusLine}{"\n"}{bodyOf(sqli.evidence.response)}</pre>
          </div>
        </section>
        <section id="verdict">
          <div>
            <h2>The agent never grades itself</h2>
            <p>
              A fixed check reads the recorded exchange and gives the verdict. For this login, it looks for a session token in
              the answer.
            </p>
            <p className="verdict"><span>Login check</span><span>Exploit confirmed</span></p>
          </div>
        </section>
        <section id="potential">
          <div>
            <h2>Unproven leads stay on the web</h2>
            <p>
              Four packages match versions with known holes, but no agent has exploited them yet. They are reported as
              potential, with the evidence attached.
            </p>
            <pre tabIndex={0}>{dependency.evidence.snippet}</pre>
          </div>
        </section>
        <section id="record">
          <div>
            <h2>See every break, with proof</h2>
            <p>
              Open any thread to read the request, the answer and the verdict. Abhimanyu proves problems and never patches
              them. Its attack traffic goes through a proxy that blocks anything out of scope.
            </p>
            <div className="links">
              {isLiveConfigured ? <StartLink primary /> : null}
              <DemoLink />
            </div>
            <small>This page plays the bundled demo scan of OWASP Juice Shop, a practice app built to be attacked.</small>
          </div>
        </section>
      </main>
    </div>
  </>);
}
