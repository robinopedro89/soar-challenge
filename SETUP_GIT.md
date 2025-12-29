# Guía para subir el proyecto a Git

## Paso 1: Inicializar el repositorio Git

```powershell
cd C:\Users\robin\Documents\infra\chalenge
git init
```

## Paso 2: Verificar el estado actual

```powershell
git status
```

## Paso 3: Configurar Git (si es la primera vez)

```powershell
git config --global user.name "Tu Nombre"
git config --global user.email "tu.email@ejemplo.com"
```

## Paso 4: Añadir todos los archivos

```powershell
git add .
```

O si quieres añadir archivo por archivo:

```powershell
git add main.py
git add README.md
git add requirements.txt
git add .gitignore
git add configs/
git add alerts/
git add mocks/
```

## Paso 5: Verificar qué se va a commitear

```powershell
git status
```

## Paso 6: Hacer el primer commit

```powershell
git commit -m "Initial commit: Mini SOAR pipeline challenge implementation"
```

## Paso 7: Crear el repositorio en GitHub

1. Ve a https://github.com/new
2. Nombre del repositorio: `soar-challenge` (o el que prefieras)
3. Descripción: "Mini SOAR pipeline - SecDevOps challenge"
4. **NO** inicialices con README, .gitignore o licencia (ya los tenemos)
5. Clic en "Create repository"

## Paso 8: Conectar el repositorio local con GitHub

```powershell
git remote add origin https://github.com/TU_USUARIO/soar-challenge.git
```

(Reemplaza `TU_USUARIO` con tu usuario de GitHub)

## Paso 9: Verificar la rama principal

```powershell
git branch -M main
```

## Paso 10: Subir el código a GitHub

```powershell
git push -u origin main
```

Si te pide autenticación, usa un Personal Access Token (no tu contraseña).

---

## Comandos útiles para verificar

```powershell
# Ver el historial de commits
git log --oneline

# Ver qué archivos están trackeados
git ls-files

# Ver diferencias antes de commitear
git diff
```

