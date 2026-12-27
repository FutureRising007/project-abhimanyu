/** The product mark: an arrow through two broken rings. `busy` turns the rings while work is going on. */
export function Mark({ busy = false }: { busy?: boolean }) {
  return (
    <svg className={`mark${busy ? " busy" : ""}`} viewBox="0 0 32 32" aria-hidden="true">
      <g className="outer"><circle cx="16" cy="16" r="13.5" pathLength="100" strokeDasharray="82 18" strokeDashoffset="3.5" /></g>
      <g className="inner"><circle cx="16" cy="16" r="7.5" pathLength="100" strokeDasharray="70 30" strokeDashoffset="-2.5" /></g>
      <path d="M13 19 20.5 6.5 31 1 25.5 11.5Z" />
    </svg>
  );
}
