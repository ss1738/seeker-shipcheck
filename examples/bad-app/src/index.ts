// Bad example: partial SIWS payload and a client-side-only SGT decision.
export async function demo(wallet: any) {
  await wallet.signIn({ address: wallet.account?.address });
  const isSeeker = await wallet.hasSeekerGenesisToken(wallet.account?.address);
  return isSeeker;
}
