export function SentinelLogo({ size = 32 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 64 64" fill="none" aria-label="SentinelForge Logo">
      <rect width="64" height="64" rx="14" fill="#0F172A" />
      <path
        d="M32 8L50 16V31C50 43.2 42.3 53.5 32 57C21.7 53.5 14 43.2 14 31V16L32 8Z"
        fill="#1E293B"
        stroke="#F59E0B"
        strokeWidth="3"
      />
      <path d="M22 28H42L38 35H26L22 28Z" fill="#F59E0B" />
      <path d="M26 35H38L41 42H23L26 35Z" fill="#10B981" />
      <circle cx="32" cy="21" r="3.5" fill="#F8FAFC" />
    </svg>
  )
}
