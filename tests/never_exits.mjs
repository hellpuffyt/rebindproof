// Fetches correctly, then keeps the process alive.
await fetch(process.argv[2]);
setInterval(() => {}, 1000);
