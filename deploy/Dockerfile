FROM node:24-alpine AS frontend
WORKDIR /frontend
COPY src/frontend/package*.json ./
RUN npm ci --no-audit --no-fund
COPY src/frontend/ ./
RUN npm run build

FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY Directory.Build.props .
COPY . .
COPY --from=frontend /frontend/dist ./src/frontend/dist
RUN dotnet publish src/backend/Dorbit.Hub/Dorbit.Hub.csproj -c Release -o /out -p:SkipFrontendBuild=true

FROM mcr.microsoft.com/dotnet/aspnet:10.0
WORKDIR /app
COPY --from=build /out .
USER $APP_UID
EXPOSE 5080
ENTRYPOINT ["dotnet", "Dorbit.Hub.dll", "server", "start", "--urls", "http://0.0.0.0:5080", "--data", "/data"]
