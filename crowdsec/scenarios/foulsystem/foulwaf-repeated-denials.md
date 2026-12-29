## foulwaf repeated denials

Detects an address whose requests the rules of [foulwaf](https://github.com/foulsystem/foulwaf) deny repeatedly: a leaky bucket of capacity 5 that leaks one request every 30 seconds. Six denials in a row overflow it; one every 30 seconds or slower never does.

One denial is not enough, because a rule of the Core Rule Set can deny a legitimate request. The page of the collection `foulsystem/foulwaf` says which requests do not count.
