FROM nginx:1.27-alpine

COPY html/ /usr/share/nginx/html/

# 绕过官方 entrypoint 对 /etc/nginx 的写操作，配合只读根文件系统。
ENTRYPOINT ["nginx", "-g", "daemon off;"]
