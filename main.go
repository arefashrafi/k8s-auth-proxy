package main

import (
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"

	"k8s-auth-proxy/authentication"

	"github.com/gin-gonic/gin"
	"github.com/joho/godotenv"
)

func proxy(c *gin.Context) {

	authorized, err := authentication.Authorize(c.Request)

	if err != nil || !authorized {
		c.JSON(http.StatusUnauthorized, gin.H{
			"error": err.Error(),
		})
		return
	}

	remote, err := url.Parse(os.Getenv("REMOTE_URL"))
	if err != nil {
		panic(err)
	}

	proxy := httputil.NewSingleHostReverseProxy(remote)
	proxy.Director = func(req *http.Request) {
		req.Header = c.Request.Header
		req.Host = remote.Host
		req.URL.Scheme = remote.Scheme
		req.URL.Host = remote.Host
		req.URL.Path = c.Param("proxyPath")
	}

	proxy.ServeHTTP(c.Writer, c.Request)
}

func main() {
	err := godotenv.Load()
	if err != nil {
		panic("Error loading .env file")
	}

	r := gin.Default()

	r.Any("/*proxyPath", proxy)

	r.Run(":8080")
}
