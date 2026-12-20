const MEMBER_RATE = 0.17;
function harborQuote(total, member) {
  return member ? Math.round(total * (1 - MEMBER_RATE)) : total;
}
module.exports = { MEMBER_RATE, harborQuote };
