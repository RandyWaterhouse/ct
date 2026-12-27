"""
    2D vector basis reduction
    based on Trappe/Washington "Introduction to Cryptography with Coding Theory",
    page 377ff
"""
import sys
import math
from decimal import Decimal, ROUND_HALF_DOWN

def inner_product(v, w):
    assert len(v) == len(w)
    return sum([v[i] * w[i] for i in range(len(v))])

def norm(v):
    return math.sqrt(inner_product(v, v))

def vector_angle(v, w):
    #print("vector_angle:", v, w, inner_product(v, w), norm(v), norm(w), norm(v)*norm(w))
    return 180 * math.acos(inner_product(v, w) / (norm(v) * norm(w))) / math.pi

def closest_integer(x):
    return int(Decimal(str(x)).quantize(Decimal("1"), rounding=ROUND_HALF_DOWN))

def lattice_reduction_2d(v1, v2):
    print("lattice_reduction_2d:", v1, v2)
    while True:
        print("loop:", v1, v2)
        l1, l2 = norm(v1), norm(v2)
        assert l1 != 0 != l2, "One of the vectors is the zero vector, dummy!"
        if l2 < l1:
            # swap the vectors
            print("swapping...")
            v1, v2 = v2, v1
        q = inner_product(v1, v2) / norm(v1)**2
        t = closest_integer(q)
        print("q, t = %.3f, %d" %(q, t))
        if t == 0:
            return v1, v2
        v2 = (v2[0] - t * v1[0], v2[1] - t * v1[1])

print("\nresult:", lattice_reduction_2d((30, 57), (37, 72)))
