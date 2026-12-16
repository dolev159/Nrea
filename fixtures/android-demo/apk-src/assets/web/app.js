// Synthetic runtime JavaScript shipped inside the fixture APK (not minified).
// Plain runtime JS outside src/ is not flagged as shipped source.
export function computeTotal(seats, monthlyUsd) {
  if (seats <= 0 || monthlyUsd <= 0) return 0;
  const discount = seats >= 25 ? 20 : 0;
  return Math.floor((seats * monthlyUsd * (100 - discount)) / 100);
}
