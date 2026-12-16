const MEMBER_DISCOUNT_RATE=.15;function calculateTotal(t,e){const n=Math.max(0,Math.round(Number(t)||0)),o=e?Math.round(n*MEMBER_DISCOUNT_RATE):0;return{subtotal:n,discount:o,total:n-o}}"undefined"!=typeof module&&module.exports&&(module.exports={MEMBER_DISCOUNT_RATE,calculateTotal});
//# sourceMappingURL=app.js.map
