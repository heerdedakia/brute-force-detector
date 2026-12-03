FROM gcc:13-bookworm AS builder

WORKDIR /app
COPY backend ./backend
COPY Makefile ./

RUN gcc -std=c11 -Wall -Wextra -pedantic -O2 \
    backend/main.c \
    backend/deque.c backend/hashtable.c backend/heap.c \
    backend/circular_queue.c backend/linkedlist.c backend/stack.c \
    backend/parser.c backend/homoglyph.c backend/auth.c \
    backend/detector.c backend/simulator.c backend/baseline.c \
    backend/evaluation.c backend/platform.c backend/json.c \
    backend/app.c backend/api.c backend/server.c \
    -o detector

FROM debian:bookworm-slim

WORKDIR /app
COPY --from=builder /app/detector ./detector
COPY frontend ./frontend
COPY data ./data

ENV PORT=8080
ENV HOST=0.0.0.0
EXPOSE 8080

CMD ["./detector", "--host", "0.0.0.0"]
