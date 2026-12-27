### DATA

p = 63079
P = (48622,27709)
Q = (9460,13819)

### SOLUTION

# First, we will find the A and B of the equation of the curve, and then we are going to add P and Q:

x_1, y_1 = P 
x_2, y_2 = Q

# We know that A,B in F_63079 are such that y^2 = x^3 + Ax + B for both (x,y) = P, Q
# Therefore, we know that 
# y_1^2 - x_1^3 = Ax_1 + B
# y_2^2 - x_2^3 = Ax_2 + B 

# Therefore 

# y_1^2 - x_1^3 - y_2^2 + x_2^3 = A * (x_1 - x_2)

A = (y_1**2 - x_1**3 - y_2**2 + x_2**3) * pow(x_1 - x_2, -1, p)
A %= p

B = y_1**2 - x_1**3 - A*x_1

assert( (y_1**2 - x_1**3 - A*x_1 - B) % p == 0)
assert( (y_2**2 - x_2**3 - A*x_2 - B) % p == 0)

from ecdsa.ellipticcurve import CurveFp, Point

E = CurveFp(p, A, B)
P = Point(E, P[0], P[1])
Q = Point(E, Q[0], Q[1])

print((P+Q).x())
