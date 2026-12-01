"""Minimum byte activity of one nonzero lane in a four-round AES window."""
import numpy as np
from scipy.optimize import Bounds, LinearConstraint, milp

def minimum(rounds):
    count = 16 * rounds + 4 * (rounds - 1)
    rows, lower, upper = [], [], []
    def constraint(indices, values, lo, hi):
        row = np.zeros(count)
        row[indices] = values
        rows.append(row)
        lower.append(lo)
        upper.append(hi)
    constraint(list(range(16)), 1, 1, 16)
    for r in range(rounds - 1):
        for c in range(4):
            inputs = [16*r + 4*((c+j)%4) + j for j in range(4)]
            outputs = [16*(r+1) + 4*c + j for j in range(4)]
            active = 16*rounds + 4*r + c
            indices = inputs + outputs + [active]
            constraint(indices, [1]*8 + [-5], 0, np.inf)
            constraint(indices, [1]*8 + [-8], -np.inf, 0)
    cost = np.zeros(count)
    cost[:16*rounds] = 1
    result = milp(cost, integrality=np.ones(count), bounds=Bounds(0,1),
                  constraints=LinearConstraint(rows,lower,upper),
                  options={"mip_rel_gap":0})
    assert result.success and abs(result.fun-result.mip_dual_bound)<1e-6
    return round(result.fun)

for rounds in range(1,5):
    print(rounds, minimum(rounds))
