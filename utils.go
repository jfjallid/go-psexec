// MIT License
//
// # Copyright (c) 2026 Jimmy Fjällid
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

package main

import (
	"fmt"
	"math/rand"
)

// From stackoverflow
// https://stackoverflow.com/questions/22892120/how-to-generate-a-random-string-of-a-fixed-length-in-go
const letterBytes = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

// Non-PRNG used here
// This is only used for avoiding duplicate identifiers
func GetPseudoRandString(n int) string {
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

func pkcs7Pad(data []byte, blockSize int) []byte {
	padding := blockSize - (len(data) % blockSize)
	padded := make([]byte, len(data)+padding)
	copy(padded, data)
	for i := len(data); i < len(padded); i++ {
		padded[i] = byte(padding)
	}
	return padded
}

func unpadd(data []byte, blocksize int) ([]byte, error) {
	dlen := len(data)
	if dlen > 0 {
		if dlen%blocksize != 0 {
			err := fmt.Errorf("Datalen is not a multiple of the blocksize")
			return nil, err
		}

		if data[dlen-1] > byte(blocksize) {
			err := fmt.Errorf("Invalid or missing padding")
			return nil, err
		}
		padlen := data[dlen-1]
		for i := dlen - 1; i > dlen-int(padlen)-1; i-- {
			if data[i] != padlen {
				err := fmt.Errorf("Invalid or missing padding")
				return nil, err
			}
		}
		unpadded := make([]byte, len(data)-int(padlen))
		copy(unpadded, data[:len(unpadded)])
		return unpadded, nil
	}
	return nil, fmt.Errorf("No data to unpadd")
}
