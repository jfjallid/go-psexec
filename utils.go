package main

import (
    "math/rand"
    "fmt"
)

// From stackoverflow
// https://stackoverflow.com/questions/22892120/how-to-generate-a-random-string-of-a-fixed-length-in-go
const letterBytes = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

// Non-PRNG used here
// This is only used for avoiding duplicate identifiers
func GetPsuedoRandString(n int) string {
	b := make([]byte, n)
	for i := range b {

		b[i] = letterBytes[rand.Int63()%int64(len(letterBytes))]
	}
	return string(b)
}

func reverse(a []byte) {
    for i, j := 0, len(a)-1; i < j; i, j = i+1, j-1 {
	    a[i], a[j] = a[j], a[i]
	}
    return
}

func padd(data []byte, blocksize int) []byte {
    dlen := len(data)
    var pad []byte
    diff := dlen % blocksize
    if diff == 0 {
        // Add extra block
        pad = make([]byte, blocksize)
        for i:= 0; i<blocksize; i++ {
            pad[i] = byte(blocksize)
        }
    } else {
        paddlen := blocksize - diff
        pad = make([]byte, paddlen)
        for i:= 0; i<paddlen; i++ {
            pad[i] = byte(paddlen)
        }
    }

    return append(data, pad...)
}

func unpadd(data []byte, blocksize int) ([]byte, error) {
    dlen := len(data)
    if dlen > 0 {
        if dlen % blocksize != 0 {
            err := fmt.Errorf("Datalen is not a multiple of the blocksize")
            fmt.Println(err)
            return nil, err
        }

        if data[dlen-1] > byte(blocksize) {
            err := fmt.Errorf("Invalid or missing padding")
            fmt.Println(err)
            return nil, err
        }
        padlen := data[dlen-1]
        for i:= dlen-1; i>dlen-int(padlen)-1; i-- {
            if data[i] != padlen {
                err := fmt.Errorf("Invalid or missing padding")
                fmt.Println(err)
                return nil, err
            }
        }
        unpadded := make([]byte, len(data)-int(padlen))
        copy(unpadded, data[:len(unpadded)])
        //return data[:len(data)-int(padlen)], nil
        return unpadded, nil
    }
    return nil, fmt.Errorf("No data to unpadd")
}
