FROM node:22-alpine

RUN apk add --no-cache git

WORKDIR /app

COPY package.json ./
COPY bin ./bin
COPY src ./src
COPY LICENSE README.md SECURITY.md ./

RUN chown -R node:node /app
USER node

EXPOSE 4040

ENTRYPOINT ["node", "bin/aegis.js"]
CMD ["dashboard", "--host", "0.0.0.0", "--port", "4040"]
