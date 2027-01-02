@secure()
param credential string
output configured bool = !empty(credential)
