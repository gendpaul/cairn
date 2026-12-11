"""
options_math.py — Program F reproducible financial mathematics (Phase IV §8).
European options: Black-Scholes-Merton, Cox-Ross-Rubinstein binomial, Monte Carlo,
implied volatility, Greeks, Merton jump-diffusion. Pure stdlib. SYNTHETIC inputs only.
Run: python options_math.py
"""
import math, random

def _norm_cdf(x): return 0.5*(1+math.erf(x/math.sqrt(2)))
def _norm_pdf(x): return math.exp(-0.5*x*x)/math.sqrt(2*math.pi)

def bsm(S, K, T, r, sigma, call=True):
    """Black-Scholes-Merton price + Greeks. S spot, K strike, T years, r rate, sigma vol."""
    if T <= 0 or sigma <= 0:
        intrinsic = max(0.0, (S-K) if call else (K-S)); return {"price":intrinsic}
    d1 = (math.log(S/K)+(r+0.5*sigma*sigma)*T)/(sigma*math.sqrt(T))
    d2 = d1 - sigma*math.sqrt(T)
    if call:
        price = S*_norm_cdf(d1) - K*math.exp(-r*T)*_norm_cdf(d2)
        delta = _norm_cdf(d1); rho = K*T*math.exp(-r*T)*_norm_cdf(d2)
        theta = (-S*_norm_pdf(d1)*sigma/(2*math.sqrt(T)) - r*K*math.exp(-r*T)*_norm_cdf(d2))
    else:
        price = K*math.exp(-r*T)*_norm_cdf(-d2) - S*_norm_cdf(-d1)
        delta = _norm_cdf(d1)-1; rho = -K*T*math.exp(-r*T)*_norm_cdf(-d2)
        theta = (-S*_norm_pdf(d1)*sigma/(2*math.sqrt(T)) + r*K*math.exp(-r*T)*_norm_cdf(-d2))
    gamma = _norm_pdf(d1)/(S*sigma*math.sqrt(T))
    vega = S*_norm_pdf(d1)*math.sqrt(T)
    return {"price":price,"delta":delta,"gamma":gamma,"vega":vega/100,"theta":theta/365,"rho":rho/100}

def binomial(S, K, T, r, sigma, call=True, steps=500, american=False):
    dt=T/steps; u=math.exp(sigma*math.sqrt(dt)); d=1/u
    p=(math.exp(r*dt)-d)/(u-d); disc=math.exp(-r*dt)
    vals=[max(0.0,(S*u**j*d**(steps-j)-K) if call else (K-S*u**j*d**(steps-j))) for j in range(steps+1)]
    for i in range(steps,0,-1):
        for j in range(i):
            vals[j]=disc*(p*vals[j+1]+(1-p)*vals[j])
            if american:
                St=S*u**j*d**(i-1-j); ex=(St-K) if call else (K-St)
                vals[j]=max(vals[j],ex)
    return vals[0]

def monte_carlo(S,K,T,r,sigma,call=True,n=200_000,seed=42):
    random.seed(seed); disc=math.exp(-r*T); drift=(r-0.5*sigma*sigma)*T; vol=sigma*math.sqrt(T)
    tot=0.0; tot2=0.0
    for _ in range(n):
        ST=S*math.exp(drift+vol*random.gauss(0,1))
        pay=max(0.0,(ST-K) if call else (K-ST)); tot+=pay; tot2+=pay*pay
    mean=disc*tot/n; var=disc*disc*(tot2/n-(tot/n)**2); se=math.sqrt(var/n)
    return mean, se

def implied_vol(price,S,K,T,r,call=True):
    lo,hi=1e-4,5.0
    for _ in range(100):
        mid=(lo+hi)/2; p=bsm(S,K,T,r,mid,call)["price"]
        if abs(p-price)<1e-8: return mid
        if p>price: hi=mid
        else: lo=mid
    return (lo+hi)/2

def merton_jump(S,K,T,r,sigma,lam,muJ,sigJ,call=True,terms=40):
    """Merton (1976) jump-diffusion price (Poisson-weighted BSM sum).
    kappa = E[Y-1] = exp(muJ+0.5 sigJ^2)-1 ; lam' = lam(1+kappa) is the risk-neutral
    jump intensity used for the Poisson weights; the compensator is lam*kappa."""
    kappa = math.exp(muJ+0.5*sigJ*sigJ)-1.0
    lamp = lam*(1.0+kappa)            # lambda' for the Poisson weights
    price=0.0
    for k in range(terms):
        rk = r - lam*kappa + k*(muJ+0.5*sigJ*sigJ)/T   # compensator = lam*kappa
        sk = math.sqrt(sigma*sigma + k*sigJ*sigJ/T)
        w = math.exp(-lamp*T)*(lamp*T)**k/math.factorial(k)
        price += w*bsm(S,K,T,rk,sk,call)["price"]
    return price

if __name__=="__main__":
    S,K,T,r,sig=100,100,0.5,0.04,0.6   # synthetic: crypto-like 60% vol, 6mo
    print("="*80); print("PROGRAM F — financial math self-check (SYNTHETIC inputs)"); print("="*80)
    print(f"S={S} K={K} T={T}yr r={r} sigma={sig}")
    c=bsm(S,K,T,r,sig,True); p=bsm(S,K,T,r,sig,False)
    print(f"\nBSM call = {c['price']:.4f}   put = {p['price']:.4f}")
    print(f"  put-call parity check: C-P = {c['price']-p['price']:.4f}  vs  S-K*e^-rT = {S-K*math.exp(-r*T):.4f}")
    print(f"  call Greeks: delta={c['delta']:.4f} gamma={c['gamma']:.4f} vega={c['vega']:.4f} theta={c['theta']:.4f} rho={c['rho']:.4f}")
    print(f"\nBinomial(500) call = {binomial(S,K,T,r,sig,True,500):.4f}  (BSM {c['price']:.4f})")
    print(f"American put binomial = {binomial(S,K,T,r,sig,False,500,american=True):.4f}  (Euro put {p['price']:.4f})")
    mc,se=monte_carlo(S,K,T,r,sig,True)
    print(f"MonteCarlo call = {mc:.4f} +/- {1.96*se:.4f} (95% CI)  (BSM {c['price']:.4f})")
    iv=implied_vol(c['price'],S,K,T,r,True)
    print(f"Implied vol from call price {c['price']:.4f} = {iv:.4f}  (true {sig})")
    jd=merton_jump(S,K,T,r,sig,lam=1.0,muJ=-0.1,sigJ=0.3,call=True)
    print(f"Merton jump-diffusion call = {jd:.4f}  (vs diffusion-only {c['price']:.4f}; jumps add value)")
