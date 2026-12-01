package backup

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
)

const (
	opensslMagic = "Salted__"
	pbkdf2Iter   = 600000
	bufferSize   = 64 << 10
)

func deriveCipher(passphrase string, salt []byte) (cipher.Block, []byte, error) {
	dk, err := pbkdf2.Key(sha256.New, passphrase, salt, pbkdf2Iter, 48)
	if err != nil {
		return nil, nil, err
	}
	block, err := aes.NewCipher(dk[:32])
	return block, dk[32:], err
}

// EncryptFile creates an OpenSSL-compatible AES-256-CBC PBKDF2 backup.
func EncryptFile(srcPath, dstPath, passphrase string) error {
	source, err := openArchiveFile(srcPath)
	if err != nil {
		return err
	}
	defer source.Close()
	return publishFile(dstPath, func(dst *os.File) error {
		return encrypt(source, dst, passphrase)
	})
}

func encrypt(src io.Reader, dst io.Writer, passphrase string) error {
	salt := make([]byte, 8)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	block, iv, err := deriveCipher(passphrase, salt)
	if err != nil {
		return err
	}
	if _, err := dst.Write(append([]byte(opensslMagic), salt...)); err != nil {
		return err
	}
	encrypter := cipher.NewCBCEncrypter(block, iv)
	buffer := make([]byte, bufferSize)
	for {
		n, err := io.ReadFull(src, buffer)
		final := errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
		if err != nil && !final {
			return err
		}
		if final {
			pad := aes.BlockSize - n%aes.BlockSize
			for i := n; i < n+pad; i++ {
				buffer[i] = byte(pad)
			}
			n += pad
		}
		encrypter.CryptBlocks(buffer[:n], buffer[:n])
		if _, err := dst.Write(buffer[:n]); err != nil {
			return err
		}
		if final {
			return nil
		}
	}
}

// DecryptFile streams a legacy OpenSSL-compatible backup into a private, atomically published file.
func DecryptFile(srcPath, dstPath, passphrase string) error {
	source, err := openArchiveFile(srcPath)
	if err != nil {
		return err
	}
	defer source.Close()
	return publishFile(dstPath, func(dst *os.File) error {
		return decrypt(source, dst, passphrase)
	})
}

func decrypt(src io.Reader, dst io.Writer, passphrase string) error {
	var header [16]byte
	if _, err := io.ReadFull(src, header[:]); err != nil || string(header[:8]) != opensslMagic {
		return fmt.Errorf("not an OpenSSL Salted__ encrypted file")
	}
	block, iv, err := deriveCipher(passphrase, header[8:])
	if err != nil {
		return err
	}
	decrypter := cipher.NewCBCDecrypter(block, iv)
	buffer := make([]byte, bufferSize)
	var last []byte
	var trailing [aes.BlockSize]byte
	for {
		n, err := io.ReadFull(src, buffer)
		final := errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
		if err != nil && !final {
			return err
		}
		if n%aes.BlockSize != 0 {
			return fmt.Errorf("invalid ciphertext block alignment")
		}
		if n != 0 {
			decrypter.CryptBlocks(buffer[:n], buffer[:n])
			if _, err := dst.Write(last); err != nil {
				return err
			}
			if _, err := dst.Write(buffer[:n-aes.BlockSize]); err != nil {
				return err
			}
			copy(trailing[:], buffer[n-aes.BlockSize:n])
			last = trailing[:]
		}
		if final {
			break
		}
	}
	if len(last) == 0 {
		return fmt.Errorf("missing ciphertext blocks")
	}
	pad := int(last[len(last)-1])
	if pad < 1 || pad > aes.BlockSize {
		return fmt.Errorf("decryption failed (bad passphrase or corrupt padding)")
	}
	for _, value := range last[len(last)-pad:] {
		if int(value) != pad {
			return fmt.Errorf("decryption failed (bad passphrase or corrupt padding)")
		}
	}
	_, err = dst.Write(last[:len(last)-pad])
	return err
}

// IsEncryptedFile checks the OpenSSL header without decrypting the file.
func IsEncryptedFile(path string) bool {
	file, err := openArchiveFile(path)
	if err != nil {
		return false
	}
	defer file.Close()
	var header [8]byte
	_, err = io.ReadFull(file, header[:])
	return err == nil && string(header[:]) == opensslMagic
}
