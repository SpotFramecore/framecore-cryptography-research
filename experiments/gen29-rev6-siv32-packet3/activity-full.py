"""Binary support relaxation for fixed round offsets, all four 128-bit lanes."""
from math import ceil
import numpy as np
from scipy.optimize import Bounds, LinearConstraint, milp
from scipy.sparse import coo_matrix
import json

def solve(rounds, seconds):
    rows, cols, coeff, lo, hi = [], [], [], [], []
    def add(indices, weights, lower, upper):
        rows.extend([len(lo)] * len(indices))
        cols.extend(indices)
        coeff.extend(weights)
        lo.append(lower)
        hi.append(upper)
    window_start = 64*rounds + 16*(rounds-1)
    count = window_start + rounds
    def shifted(pos):
        lane, offset = divmod(pos,16)
        col,row = divmod(offset,4)
        return lane*16+4*((col+row)%4)+row
    for r in range(rounds):
        add(list(range(64*r,64*r+64)), [1]*64,1,64)
        if r%4==0:
            add(list(range(64*r,64*(r+4))),[1]*256,25,256)
            if r+4<rounds:
                # A nonzero S5 column touches at least five input/output lanes in total.
                add(list(range(window_start+r,window_start+r+8)),[1]*8,5,8)
            for lane in range(4):
                flag = window_start + r + lane
                window = [64*t+16*lane+j for t in range(r,r+4) for j in range(16)]
                add(window+[flag],[1]*64+[-25],0,np.inf)
                add(window+[flag],[1]*64+[-64],-np.inf,0)
        if r+1==rounds:
            break
        for g in range(16):
            if (r+1)%4==0:
                ins=[shifted(16*i+g) for i in range(4)]
                outs=[16*j+((g+j)%16) for j in [i^(g%4) for i in range(4)]]
            else:
                outs=[4*g+j for j in range(4)]
                ins=[shifted(pos) for pos in outs]
            flag=64*rounds+16*r+g
            ix=[64*r+i for i in ins]+[64*(r+1)+i for i in outs]+[flag]
            add(ix,[1]*8+[-5],0,np.inf)
            add(ix,[1]*8+[-8],-np.inf,0)
    mat=coo_matrix((coeff,(rows,cols)),shape=(len(lo),count)).tocsc()
    c=np.zeros(count);c[:64*rounds]=1
    res=milp(c,integrality=np.ones(count),bounds=Bounds(0,1),
             constraints=LinearConstraint(mat,lo,hi),options={"time_limit":seconds,"mip_rel_gap":0})
    bound=getattr(res,"mip_dual_bound",None)
    return dict(rounds=rounds,window_floor=25*(rounds//4),solver_dual=bound,
                support_incumbent=res.fun,solver_status=res.message,seconds=seconds)
for rounds in (8,16):
    print(json.dumps(solve(rounds,40)),flush=True)
