package eas

import (
	"bytes"
	"errors"
)

type tag struct{ page, token byte }
type node struct {
	tag
	text     string
	children []node
}

func el(page, token byte, children ...node) node {
	return node{tag: tag{page, token}, children: children}
}
func value(page, token byte, text string) node { return node{tag: tag{page, token}, text: text} }

func (n node) child(page, token byte) node {
	for _, c := range n.children {
		if c.tag == (tag{page, token}) {
			return c
		}
	}
	return node{}
}

func encode(root node) []byte {
	out := []byte{3, 1, 106, 0}
	var page byte
	var write func(node)
	write = func(n node) {
		if n.page != page {
			out = append(out, 0, n.page)
			page = n.page
		}
		if n.text == "" && len(n.children) == 0 {
			out = append(out, n.token)
			return
		}
		out = append(out, n.token|0x40)
		if n.text != "" {
			out = append(out, 3)
			out = append(out, n.text...)
			out = append(out, 0)
		}
		for _, c := range n.children {
			write(c)
		}
		out = append(out, 1)
	}
	write(root)
	return out
}

var errWBXML = errors.New("invalid ActiveSync WBXML response")

func decode(raw []byte) (node, error) {
	if len(raw) < 5 || !bytes.Equal(raw[:4], []byte{3, 1, 106, 0}) {
		return node{}, errWBXML
	}
	var page byte
	var stack []*node
	root := node{}
	count := 0
	for offset := 4; offset < len(raw); {
		b := raw[offset]
		offset++
		switch b {
		case 0:
			if offset == len(raw) {
				return node{}, errWBXML
			}
			page = raw[offset]
			offset++
		case 1:
			if len(stack) == 0 {
				return node{}, errWBXML
			}
			stack = stack[:len(stack)-1]
		case 3:
			i := bytes.IndexByte(raw[offset:], 0)
			if len(stack) == 0 || i < 0 {
				return node{}, errWBXML
			}
			n := stack[len(stack)-1]
			n.text += string(raw[offset : offset+i])
			offset += i + 1
		case 0xc3:
			size := 0
			for {
				if offset == len(raw) || size > 1<<20 {
					return node{}, errWBXML
				}
				ch := raw[offset]
				offset++
				size = (size << 7) | int(ch&127)
				if ch&128 == 0 {
					break
				}
			}
			if size > len(raw)-offset || len(stack) == 0 {
				return node{}, errWBXML
			}
			offset += size
		default:
			if b&0x80 != 0 || b&0x3f < 5 || len(stack) >= 32 || count >= 16000 {
				return node{}, errWBXML
			}
			count++
			next := node{tag: tag{page, b & 0x3f}}
			var added *node
			if len(stack) == 0 {
				if root.token != 0 {
					return node{}, errWBXML
				}
				root = next
				added = &root
			} else {
				parent := stack[len(stack)-1]
				parent.children = append(parent.children, next)
				added = &parent.children[len(parent.children)-1]
			}
			if b&0x40 != 0 {
				stack = append(stack, added)
			}
		}
	}
	if len(stack) != 0 || root.token == 0 {
		return node{}, errWBXML
	}
	return root, nil
}
