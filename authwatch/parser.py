"""Parse relevant security information like IP, attack log, etc and put it in a list"""

def parse_auth_log(path):


    with open(path) as f:
        count = 0
        for line in f:

             if "Failed password for" in line:

                 count+=1

    return count

        