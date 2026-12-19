<img width="1336" height="824" alt="file_00000000b11081f4968144033d7af98a" src="https://github.com/user-attachments/assets/6c20118d-e2f0-49a3-bdd3-b2d5f1d322f9" />


# Hextopsy 1.0 — by 5kidRo0t | Code generation and development in collaboration with ChatGPT (OpenAI)

Free and open-source static malware analysis toolkit for GNU/Linux · GPL-3.0

## 🇪🇸 ¿Cómo instalar Hextopsy?

1. En GitHub, pulsa **Code → Download ZIP** y extrae el contenido.
2. Abre una terminal dentro de la carpeta de Hextopsy.
3. Ejecuta:

```bash
bash install.sh
```

El instalador prepara las dependencias, construye la imagen de análisis y verifica el aislamiento. No necesitas instalar manualmente las herramientas de análisis.

**Requisitos:** GNU/Linux x86-64, Python 3, Podman rootless y cgroups v2. Orientado a Ubuntu 24.04 LTS. Se requiere Internet durante la instalación. No ejecutes Hextopsy ni su instalador con `sudo`; el instalador solicitará permisos si necesita instalar dependencias del sistema en Debian/Ubuntu.

### 🚀 ¿Cómo utilizar Hextopsy?

Desde la carpeta del proyecto, ejecuta:

```bash
python3 hextopsy.py /ruta/al/archivo.exe
```

Elige la carpeta donde quieres guardar los informes o pulsa ENTER para utilizar el directorio actual. Al finalizar, Hextopsy te permitirá asignar un nombre a la muestra para generar su regla YARA. El tamaño máximo admitido es de **100 MiB**.

### 🔄 Actualizar las herramientas

Con cualquier análisis de Hextopsy finalizado o cancelado, ejecuta:

```bash
bash update.sh
```

Se necesita Internet para actualizar. Utiliza `bash update.sh --versions` para consultar las versiones o `bash update.sh --rollback` para recuperar la imagen anterior.

### ¿Qué es Hextopsy?

Hextopsy automatiza la extracción inicial de información de archivos sospechosos, especialmente ejecutables PE de Windows. Ejecuta Binwalk, PECheck, PEframe, ExifTool, FLOSS y Strings, y guarda los resultados en informes de texto independientes.

También genera y valida reglas YARA para identificar **la muestra exacta**, utilizando su tamaño y SHA-256, e incluye los hashes MD5, SHA-256 y SHA-512 como metadatos.

### ⚠️ Aviso de seguridad y errores

> [!WARNING]
> Esta es la primera versión oficial (1.0) y puede contener errores. Las herramientas de análisis se ejecutan en contenedores temporales Rootless Podman sin red, con permisos restringidos y límites de recursos. Hextopsy verifica el aislamiento y rechaza el análisis si no cumple los requisitos. Sin embargo, ningún aislamiento garantiza una seguridad absoluta. Se recomienda utilizar un entorno dedicado y aislado.

Puedes comprobar el aislamiento sin utilizar malware:

```bash
python3 tests/verify_isolation.py
```

El software se distribuye tal cual, sin garantías. En la medida permitida por la legislación aplicable, el autor no se hace responsable de daños derivados del uso de Hextopsy ni de su utilización indebida.

Comunica cualquier error a **[skidoxroot@gmail.com](mailto:skidoxroot@gmail.com)**, indicando la distribución, la versión y los mensajes de error, sin adjuntar muestras de malware.

---

## 🇬🇧 How to install Hextopsy

1. On GitHub, select **Code → Download ZIP** and extract the contents.
2. Open a terminal in the Hextopsy directory.
3. Run:

```bash
bash install.sh
```

The installer prepares the dependencies, builds the analysis image and verifies isolation. You do not need to install the analysis tools manually.

**Requirements:** x86-64 GNU/Linux, Python 3, rootless Podman and cgroups v2. Targeted at Ubuntu 24.04 LTS. Internet access is required during installation. Do not run Hextopsy or its installer with `sudo`; the installer will request privileges if system dependencies need to be installed on Debian/Ubuntu.

### 🚀 How to use Hextopsy

From the project directory, run:

```bash
python3 hextopsy.py /path/to/file.exe
```

Choose the directory where you want to save the reports or press ENTER to use the current directory. After analysis, Hextopsy allows you to name the sample for YARA rule generation. The maximum supported file size is **100 MiB**.

### 🔄 Updating the analysis tools

Once any Hextopsy analysis has finished or been cancelled, run:

```bash
bash update.sh
```

Internet access is required for updates. Use `bash update.sh --versions` to check installed versions or `bash update.sh --rollback` to restore the previous image.

### What is Hextopsy?

Hextopsy automates initial information extraction from suspicious files, particularly Windows PE executables. It runs Binwalk, PECheck, PEframe, ExifTool, FLOSS and Strings, saving their results as individual text reports.

It also generates and validates YARA rules to identify **the exact sample**, using its file size and SHA-256, with MD5, SHA-256 and SHA-512 hashes included as metadata.

### ⚠️ Security notice and bug reports

> [!WARNING]
> This is the first official release (1.0) and may contain bugs. Analysis tools run in disposable, network-isolated Rootless Podman containers with restricted permissions and resource limits. Hextopsy verifies isolation and refuses to analyze files if security requirements are not met. However, no isolation mechanism guarantees absolute security. Use a dedicated, isolated analysis environment.

You can verify isolation without using malware:

```bash
python3 tests/verify_isolation.py
```

The software is provided as is, without warranties. To the extent permitted by applicable law, the author is not responsible for damage resulting from its use or misuse.

Please report bugs to **[skidoxroot@gmail.com](mailto:skidoxroot@gmail.com)**. Include your distribution, version and error messages, without attaching malware samples.
