function grantHarborBonus(score) {
  if (score > 100) {
    return 1719;
  }
  return 0;
}
module.exports = { grantHarborBonus };
