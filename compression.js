(() => {
  "use strict";

  // Quedan 16 bytes para la etiqueta de autenticación de cada parte.
  const MAX_BYTES = 49_999_984;
  const supported =
    typeof CompressionStream === "function" &&
    typeof DecompressionStream === "function" &&
    typeof ReadableStream === "function" &&
    typeof Blob === "function" &&
    typeof Blob.prototype.slice === "function" &&
    typeof Blob.prototype.arrayBuffer === "function";

  function validSize(size) {
    return Number.isSafeInteger(size) && size >= 0 && size <= MAX_BYTES;
  }

  function checkInput(blob) {
    if (!supported) {
      throw new Error(
        "Este navegador no admite la compresión gzip. Actualízalo o usa otro navegador.",
      );
    }
    if (!validSize(blob?.size) || typeof blob.slice !== "function") {
      throw new Error(
        "El tamaño de la parte no es válido. El máximo es 49 999 984 bytes.",
      );
    }
  }

  // Limitar la entrada al descompresor evita entregarle toda la parte de
  // golpe antes de poder comprobar cuánto ha crecido la salida.
  function source(blob, step, onProgress) {
    let offset = 0;
    return new ReadableStream({
      async pull(controller) {
        if (offset === blob.size) {
          controller.close();
          return;
        }
        const end = Math.min(offset + step, blob.size);
        const bytes = await blob.slice(offset, end).arrayBuffer();
        if (bytes.byteLength !== end - offset) {
          throw new Error("La lectura del archivo está incompleta.");
        }
        controller.enqueue(new Uint8Array(bytes));
        offset = end;
        onProgress?.(offset, blob.size);
      },
    });
  }

  async function collect(stream, limit, append) {
    const reader = stream.getReader();
    let total = 0;
    try {
      for (;;) {
        const { value, done } = await reader.read();
        if (done) return total;
        if (value.byteLength > limit - total) {
          await reader.cancel().catch(() => {});
          return -1;
        }
        append(value, total);
        total += value.byteLength;
      }
    } finally {
      reader.releaseLock();
    }
  }

  async function pack(file, { onProgress } = {}) {
    checkInput(file);
    const limit = file.size - Math.max(256, Math.ceil(file.size / 100));
    if (limit <= 0) return null;

    try {
      const stream = source(file, 512 * 1024, onProgress).pipeThrough(
        new CompressionStream("gzip"),
      );
      const parts = [];
      const length = await collect(stream, limit, (chunk) => parts.push(chunk));
      return length < 0 ? null : new Blob(parts, { type: "application/gzip" });
    } catch (cause) {
      throw new Error(
        "No se pudo comprimir el archivo. Prueba sin ahorro de espacio.",
        { cause },
      );
    }
  }

  async function unpack(blob, expectedSize) {
    checkInput(blob);
    if (!validSize(expectedSize)) {
      throw new Error("El tamaño original de la parte no es válido.");
    }
    if (!blob.size) throw new Error("Faltan los datos comprimidos.");

    const output = new Uint8Array(expectedSize);
    let length;
    try {
      const stream = source(blob, 16 * 1024).pipeThrough(
        new DecompressionStream("gzip"),
      );
      length = await collect(stream, expectedSize, (chunk, offset) => {
        output.set(chunk, offset);
      });
    } catch (cause) {
      throw new Error(
        "No se pudo descomprimir el archivo. Los datos están dañados o incompletos.",
        { cause },
      );
    }
    if (length !== expectedSize) {
      throw new Error("El tamaño descomprimido no coincide con el esperado.");
    }
    return output.buffer;
  }

  globalThis.EnlaceCompression = Object.freeze({ supported, pack, unpack });
})();
