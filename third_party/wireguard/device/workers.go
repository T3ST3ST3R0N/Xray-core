package device

import (
	"runtime"
	"sync"
)

var cryptoQueues struct {
	sync.Mutex
	devices int
	encrypt *outboundQueue
	decrypt *inboundQueue
}

func acquireCryptoQueues() (*outboundQueue, *inboundQueue) {
	cryptoQueues.Lock()
	defer cryptoQueues.Unlock()
	if cryptoQueues.devices == 0 {
		cryptoQueues.encrypt = newOutboundQueue()
		cryptoQueues.decrypt = newInboundQueue()
		for range runtime.GOMAXPROCS(0) {
			go runEncryption(cryptoQueues.encrypt)
			go runDecryption(cryptoQueues.decrypt)
		}
	}
	cryptoQueues.devices++
	return cryptoQueues.encrypt, cryptoQueues.decrypt
}

func releaseCryptoQueues() {
	cryptoQueues.Lock()
	defer cryptoQueues.Unlock()
	cryptoQueues.devices--
	if cryptoQueues.devices == 0 {
		// In-flight writers keep their queue generation alive until it drains.
		cryptoQueues.encrypt.wg.Done()
		cryptoQueues.decrypt.wg.Done()
		cryptoQueues.encrypt = nil
		cryptoQueues.decrypt = nil
	}
}

// Small batches stay on the producer after taking their place in the peer queue.
const inlineCryptoBatchSize = 4
