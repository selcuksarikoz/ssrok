package session

import (
	"log"

	"ssrok/internal/utils"
)

const (
	EnvRedisHost = "REDIS_HOST"
)

func NewStore() (StoreInterface, error) {
	redisURL := utils.GetEnv(EnvRedisHost, "")

	if redisURL != "" {
		store, err := NewRedisStore(redisURL)
		if err != nil {
			log.Printf("⚠️  Redis connection failed: %v", err)
			log.Println("💾 Falling back to in-memory session store")
			return NewMemoryStore(), nil
		}
		log.Printf("💾 Using Redis session store: %s", store.Addr())
		return store, nil
	}

	log.Println("💾 Using in-memory session store")
	return NewMemoryStore(), nil
}
