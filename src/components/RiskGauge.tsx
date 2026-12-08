"use client";

export function RiskGauge({
  score,
  grade,
  verdict,
}: {
  score: number;
  grade: string;
  verdict: string;
}) {
  const pct = Math.max(2, Math.min(100, score));

  let strokeColor = "#E0E0E0";
  if (verdict === "malicious" || score >= 75) {
    strokeColor = "#FF3333";
  } else if (verdict === "suspicious" || score >= 40) {
    strokeColor = "#FF7A2F";
  } else if (score >= 20) {
    strokeColor = "#E5B842";
  }

  const radius = 34;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference * (1 - pct / 100);

  return (
    <div
      className="relative w-20 h-20 grid place-items-center shrink-0"
      aria-label={`Puntuación de riesgo ${score} de 100, grado ${grade}`}
    >
      <svg viewBox="0 0 80 80" className="absolute inset-0 w-full h-full -rotate-90">
        <circle
          cx="40"
          cy="40"
          r={radius}
          fill="none"
          stroke="rgba(255,255,255,0.10)"
          strokeWidth="5"
        />
        <circle
          cx="40"
          cy="40"
          r={radius}
          fill="none"
          stroke={strokeColor}
          strokeWidth="5"
          strokeLinecap="butt"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          style={{ transition: "stroke-dashoffset 0.8s ease-out" }}
        />
      </svg>
      <div className="text-center leading-none">
        <span className="block font-mono text-[22px] font-bold text-white tabular-nums">
          {score}
        </span>
        <span className="block font-mono text-[10px] tracking-[0.08em] text-[#8A8A8A] mt-1">
          GRADO {grade}
        </span>
      </div>
    </div>
  );
}

export function RiskBar({ score }: { score: number }) {
  let color = "bg-[#E0E0E0]";
  if (score >= 75) color = "bg-[#FF3333]";
  else if (score >= 40) color = "bg-[#FF7A2F]";
  return (
    <div className="h-1.5 w-full bg-[#1A1A1A] rounded-full overflow-hidden">
      <div
        className={`h-full ${color} transition-all duration-700`}
        style={{ width: `${Math.max(2, Math.min(100, score))}%` }}
      />
    </div>
  );
}
