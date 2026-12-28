from fpylll import IntegerMatrix, LLL

def pretty_print_matrix(M):
    """ Neatly print matrix M, adapt field with """
    w = max([len(str(max(row))) for row in M]) + 2
    frmt = ("%" + str(w) + "d") * len(M[0])
    for row in M:
        print(frmt % tuple(row))

# build cipher from hard knapsack:        
hard_knapsack = [3912776, 13851256, 7788343, 1225012, 5175033, 17880137, 14943176, 19293183]
n = len(hard_knapsack)
print("hard knapsack:", hard_knapsack)
msg = "c"
B = bin(ord(msg))[2:].zfill(n)
print("bit sequence: ", B)
cipher = sum([h for h, b in zip(hard_knapsack, B) if b == '1'])
print("cipher:       ", cipher)

# build attack matrix:
A = [[0] * i + [1] + [0] * (n - 1 - i) + [hard_knapsack[i]] for i in range(n)]
A.append([0] * n + [-cipher])
print("\nattack matrix:")
pretty_print_matrix(A)

# convert matrix and do LLL reduction:
B = IntegerMatrix.from_matrix(A)
LLL.reduction(B)
print("\nreduced basis:")
pretty_print_matrix(B)
